"""backend/app/services/document_service.py - upload, prepare, send, transfer, verify, plaintext, revoke (C4-C8)."""
import asyncio
import json
import os
import re
import time
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

from pqdx_core.algorithms import AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, b64u_encode, canonical_json, hex_decode, sha256
from pqdx_core.combiners import DEFAULT_COMBINER, derive_kek_with_combiner, validate_combiner_for_profile
from pqdx_core.envelope_core import decrypt_chunks, encrypt_chunks, split_plaintext, unwrap_dek, wrap_dek
from pqdx_core.manifest import build_manifest, manifest_bytes_and_hash
from pqdx_core.package import build_package, parse_package
from pqdx_core.padme import PADME_HEADER_LEN, padme_target_len
from pqdx_core.policy_rules import Policy, policy_in_force, profile_allowed
from pqdx_core.profiles import get_profile, is_profile_enabled
from pqdx_core.risk import DEFAULT_MODEL, assess, check_choice
from pqdx_core.signing import ctx_manifest, sign_components
from pqdx_core.verify import VerifyContext, VerifyReport, format_summary_sentence, verify_package

from ..cloud.client import CloudUnavailable
from ..config import Settings
from ..core.clock import parse_iso, utc_now, utc_now_iso
from ..core.errors import ApiError, KeyLockedError
from ..core.ids import new_id
from ..db.base import Database, Stmt
from ..storage.base import ObjectStorage
from .audit_service import AuditService
from .key_service import PLATFORM_INST_ID, KeyService, build_directory_entry
from .key_vault import KeyVault

EXT_MIME_MAP: dict[str, set[str]] = {
    "pdf": {"application/pdf"},
    "txt": {"text/plain"},
    "csv": {"text/csv", "text/plain"},
    "png": {"image/png"},
    "jpg": {"image/jpeg"},
    "jpeg": {"image/jpeg"},
    "json": {"application/json", "text/plain"},
}


def sanitize_filename(name: str) -> str:
    base = Path(name).name
    cleaned = re.sub(r"[^A-Za-z0-9._ -]", "_", base)
    cleaned = re.sub(r"_+", "_", cleaned).strip()
    cleaned = cleaned.lstrip(".")
    if not cleaned:
        cleaned = "document.bin"
    return cleaned[:120]


def validate_magic_bytes(ext: str, data: bytes) -> bool:
    if ext == "pdf":
        return data.startswith(b"%PDF-")
    if ext == "png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in ("jpg", "jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    if ext in ("txt", "csv"):
        if b"\x00" in data:
            return False
        try:
            data.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    if ext == "json":
        try:
            json.loads(data.decode("utf-8"))
            return True
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
    return False


# documents.package_sha256_hex is UNIQUE: recording the same package a second time is refused (PACKAGE_REPLAY)
MARK_SENT_SQL = (
    "UPDATE documents SET status = 'SENT', sent_at = ?, package_object_key = ?, "
    "package_size_bytes = ?, package_sha256_hex = ?, payload_sha256_hex = ?, draft_path = NULL "
    "WHERE id = ? AND status = 'READY'"
)


def is_replay_error(exc: Exception) -> bool:
    return "UNIQUE" in str(exc).upper()


async def load_cosignatures(db: Database, doc_id: str, manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Officer co-signature entries (A3) as carried in the package header and the offline bundle."""
    rows = await db.fetch_all(
        "SELECT signer_user_id, signer_role_label, component_index, algorithm, key_id, signature_b64u "
        "FROM document_signatures WHERE document_id = ? AND kind = 'cosign' ORDER BY created_at ASC, component_index ASC",
        (doc_id,),
    )
    policy_id = (manifest.get("approval") or {}).get("policy_id")
    return [
        {
            "approval_policy_id": policy_id,
            "officer_user_id": str(r["signer_user_id"]),
            "officer_role": str(r["signer_role_label"] or ""),
            "component_index": int(r["component_index"]),
            "algorithm": r["algorithm"],
            "key_id": r["key_id"],
            "signature_b64u": r["signature_b64u"],
        }
        for r in rows
    ]


class DocumentService:
    """End-to-end document lifecycle service (C4–C8, E4, A8 base)."""

    def __init__(
        self,
        db: Database,
        storage: ObjectStorage,
        settings: Settings,
        registry: AlgorithmRegistry,
        vault: KeyVault,
        audit: AuditService,
        key_svc: KeyService,
    ) -> None:
        self.db = db
        self.storage = storage
        self.settings = settings
        self.registry = registry
        self.vault = vault
        self.audit = audit
        self.key_svc = key_svc
        self._doc_locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, doc_id: str) -> asyncio.Lock:
        if doc_id not in self._doc_locks:
            self._doc_locks[doc_id] = asyncio.Lock()
        return self._doc_locks[doc_id]

    async def _load_policies(self) -> list[Policy]:
        rows = await self.db.fetch_all(
            "SELECT version, effective_from, allowed_profile_ids_json, default_profile_id, "
            "min_rank, emergency_mode FROM policies ORDER BY version ASC"
        )
        return [
            Policy(
                version=int(r["version"]),
                effective_from=str(r["effective_from"]),
                allowed_profile_ids=tuple(int(x) for x in json.loads(r["allowed_profile_ids_json"])),
                default_profile_id=int(r["default_profile_id"]),
                min_rank=int(r["min_rank"]),
                emergency_mode=bool(r["emergency_mode"]),
            )
            for r in rows
        ]

    async def _load_active_risk_model(self) -> dict[str, Any]:
        row = await self.db.fetch_one(
            "SELECT model_json FROM risk_models ORDER BY version DESC LIMIT 1"
        )
        if row is None:
            return DEFAULT_MODEL
        return dict(json.loads(row["model_json"]))

    async def upload_document(
        self,
        *,
        user: dict[str, Any],
        filename: str,
        content_type: str,
        data: bytes,
        title: str,
        document_type: str,
    ) -> dict[str, Any]:
        if len(data) == 0:
            raise ApiError("FILE_EMPTY", "Uploaded file is empty.")
        if len(data) > self.settings.max_upload_bytes:
            raise ApiError(
                "FILE_TOO_LARGE",
                f"File exceeds the maximum upload size ({self.settings.max_upload_bytes} bytes).",
            )
        safe_name = sanitize_filename(filename)
        ext = safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""
        if ext not in self.settings.allowed_ext_list():
            raise ApiError("FILE_TYPE_NOT_ALLOWED", f"File extension '.{ext}' is not allowed.")
        mime = (content_type or "").split(";", 1)[0].strip().lower()
        if mime not in EXT_MIME_MAP.get(ext, set()):
            raise ApiError("FILE_TYPE_NOT_ALLOWED", f"MIME type '{mime}' does not match '.{ext}'.")
        if not validate_magic_bytes(ext, data):
            raise ApiError(
                "FILE_TYPE_NOT_ALLOWED",
                f"This file's content does not look like a valid {ext.upper()}.",
            )

        doc_id = new_id()
        digest = sha256(data).hex()
        now = utc_now_iso()
        rel_draft = f"{user['institution_id']}/{doc_id}.bin"
        draft_path = (Path(self.settings.draft_storage_dir).resolve() / rel_draft).resolve()
        draft_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(draft_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(draft_path, 0o600)

        await self.db.execute(
            "INSERT INTO documents (id, sender_institution_id, sender_user_id, kind, document_type, "
            "title, original_filename, mime_type, size_bytes, sha256_hex, status, draft_path, created_at) "
            "VALUES (?, ?, ?, 'file', ?, ?, ?, ?, ?, ?, 'UPLOADED', ?, ?)",
            (
                doc_id,
                user["institution_id"],
                user["id"],
                document_type,
                title.strip(),
                safe_name,
                mime,
                len(data),
                digest,
                rel_draft,
                now,
            ),
        )
        await self.audit.append(
            "document.uploaded",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="document",
            entity_id=doc_id,
            payload={"size_bytes": len(data), "sha256_hex": digest, "document_type": document_type},
        )
        return await self.get_document_out(doc_id, user)

    async def prepare_document(
        self,
        *,
        doc_id: str,
        user: dict[str, Any],
        recipient_institution_ids: list[str],
        profile_id: int | None,
        shelf_life_years: int | None,
        urgency: str = "normal",
        combiner: str = DEFAULT_COMBINER,
        padding_mode: str = "none",
    ) -> dict[str, Any]:
        doc = await self.db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
        if doc is None or doc["sender_institution_id"] != user["institution_id"]:
            raise ApiError("NOT_FOUND", "Document not found.")
        if doc["status"] not in ("UPLOADED", "AWAITING_APPROVAL", "READY"):
            raise ApiError("INVALID_STATE", f"Cannot prepare document in status {doc['status']}.")
        if not doc["draft_path"]:
            raise ApiError("INVALID_STATE", "Draft expired, upload again.")

        # Validate recipients
        unique_recs = sorted(set(recipient_institution_ids))
        if not unique_recs:
            raise ApiError("VALIDATION_ERROR", "Select at least one recipient institution.")
        if len(unique_recs) != len(recipient_institution_ids):
            raise ApiError("VALIDATION_ERROR", "Duplicate recipient institutions are not allowed.")
        if len(unique_recs) > self.settings.max_recipients_per_document:
            raise ApiError("TOO_MANY_RECIPIENTS", f"Maximum {self.settings.max_recipients_per_document} recipients allowed.")
        if user["institution_id"] in unique_recs:
            raise ApiError("VALIDATION_ERROR", "You cannot send a document to your own institution.")

        for rid in unique_recs:
            rinst = await self.db.fetch_one("SELECT status FROM institutions WHERE id = ?", (rid,))
            if rinst is None:
                raise ApiError("NOT_FOUND", f"Recipient institution {rid} not found.")
            if rinst["status"] != "approved":
                raise ApiError(
                    "INSTITUTION_NOT_APPROVED",
                    "Recipient institution is not approved.",
                    {"institution_id": rid},
                )
            perm = await self.db.fetch_one(
                "SELECT allowed FROM send_permissions WHERE sender_institution_id = ? AND recipient_institution_id = ?",
                (user["institution_id"], rid),
            )
            if perm is None or not perm["allowed"]:
                raise ApiError(
                    "SEND_NOT_PERMITTED",
                    "Send permission is not granted for this recipient.",
                    {"recipient_institution_id": rid},
                )

        policies = await self._load_policies()
        now = utc_now_iso()
        policy = policy_in_force(policies, now)
        ek, es = self.registry.enabled_kem_names(), self.registry.enabled_sig_names()
        enabled_ids = [pid for pid in range(1, 8) if is_profile_enabled(pid, ek, es)[0]]

        # Risk assessment (A10)
        model = await self._load_active_risk_model()
        default_x = int(model["shelf_life_years"][doc["document_type"]])
        if shelf_life_years is not None and shelf_life_years < default_x and self.settings.risk_enforcement == "enforce":
            raise ApiError(
                "VALIDATION_ERROR",
                f"Shelf life cannot be below the model default of {default_x} years.",
            )
        risk_res = assess(
            model,
            document_type=doc["document_type"],
            shelf_life_years=shelf_life_years,
            urgency=urgency,
            size_bytes=int(doc["size_bytes"]),
            allowed_profile_ids=list(policy.allowed_profile_ids),
            enabled_profile_ids=enabled_ids,
        )

        if profile_id is None:
            if self.settings.risk_enforcement != "off" and risk_res["recommended_profile_id"] is not None:
                chosen_pid = int(risk_res["recommended_profile_id"])
            else:
                chosen_pid = policy.default_profile_id
        else:
            chosen_pid = profile_id

        if chosen_pid not in enabled_ids:
            raise ApiError("PROFILE_NOT_AVAILABLE", f"Profile {chosen_pid} is unavailable in this build.")
        if not profile_allowed(policy, chosen_pid):
            raise ApiError("POLICY_PROFILE_NOT_ALLOWED", f"Profile {chosen_pid} is not allowed by policy v{policy.version}.")

        check = check_choice(risk_res, chosen_pid)
        reasons: list[str] = []
        compliant = 1 if check["ok"] else 0
        if self.settings.risk_enforcement == "enforce":
            if not risk_res["candidates"]:
                raise ApiError("RISK_NO_COMPLIANT_PROFILE", "No profile satisfies both Mosca risk tier and active policy.")
            if not check["ok"]:
                raise ApiError(
                    "RISK_POLICY_VIOLATION",
                    "This protection will not last as long as the document must stay secret.",
                    {"reason": check["reason"], "tier": risk_res["mosca"]["tier"], "candidates": risk_res["candidates"]},
                )
        elif self.settings.risk_enforcement == "advise" and not check["ok"]:
            reasons.append(f"Risk warning: {check['reason']}")

        profile = get_profile(chosen_pid)
        try:
            validate_combiner_for_profile(combiner, profile.kem, allow_lab_only=False)
        except ValueError as exc:
            raise ApiError("INVALID_COMBINER", str(exc), {"combiner": combiner, "profile_id": chosen_pid})

        # Key coverage
        sender_key_ids: list[str] = []
        missing: list[dict[str, str]] = []
        for alg in profile.sig:
            kr = await self.db.fetch_one(
                "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'sig' AND algorithm = ? "
                "AND status = 'active' AND valid_from <= ? AND valid_until >= ? ORDER BY created_at DESC LIMIT 1",
                (user["institution_id"], alg, now, now),
            )
            if kr is None:
                missing.append({"institution_id": user["institution_id"], "purpose": "sig", "algorithm": alg})
            else:
                sender_key_ids.append(str(kr["id"]))

        rec_entries: list[dict[str, Any]] = []
        for rid in unique_recs:
            k_ids: list[str] = []
            for alg in profile.kem:
                kr = await self.db.fetch_one(
                    "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'kem' AND algorithm = ? "
                    "AND status = 'active' AND valid_from <= ? AND valid_until >= ? ORDER BY created_at DESC LIMIT 1",
                    (rid, alg, now, now),
                )
                if kr is None:
                    missing.append({"institution_id": rid, "purpose": "kem", "algorithm": alg})
                else:
                    k_ids.append(str(kr["id"]))
            rec_entries.append({"institution_id": rid, "kem_key_ids": k_ids})

        if missing:
            raise ApiError("KEY_COVERAGE_MISSING", "Missing required active keys for this profile.", {"missing": missing})

        # A3: Check active t-of-n approval policy for this institution + document_type
        ap_row = await self.db.fetch_one(
            "SELECT id, threshold_t, allowed_roles_json FROM approval_policies "
            "WHERE institution_id = ? AND document_type = ? AND is_active = 1 "
            "ORDER BY version DESC LIMIT 1",
            (user["institution_id"], doc["document_type"]),
        )
        approval_obj: dict[str, Any] | None = None
        next_status = "READY"
        if ap_row is not None:
            approval_obj = {
                "policy_id": str(ap_row["id"]),
                "threshold_t": int(ap_row["threshold_t"]),
                "allowed_roles": sorted(json.loads(ap_row["allowed_roles_json"])),
            }
            next_status = "AWAITING_APPROVAL"

        # The package header is readable by the storage provider, so a padded document states only its padded size
        est_size = int(doc["size_bytes"])
        if padding_mode == "padme":
            est_size = padme_target_len(PADME_HEADER_LEN + est_size)

        nonce_prefix_b64u = b64u_encode(os.urandom(4))
        manifest = build_manifest(
            doc_id=doc_id,
            kind=doc["kind"],
            document_type=doc["document_type"],
            title=doc["title"],
            filename=doc["original_filename"],
            mime_type=doc["mime_type"],
            size_bytes=est_size,
            sha256_hex=doc["sha256_hex"],
            created_at=now,
            sender_institution_id=user["institution_id"],
            sender_key_ids=sender_key_ids,
            recipients=rec_entries,
            profile_id=chosen_pid,
            policy_version=policy.version,
            chunk_size=self.settings.chunk_size_bytes,
            nonce_prefix_b64u=nonce_prefix_b64u,
            approval=approval_obj,
        )
        if padding_mode == "padme":
            manifest["padding"] = "padme"
        m_bytes, m_hash_hex = manifest_bytes_and_hash(manifest)
        cc = int(manifest["payload"]["chunk_count"])
        payload_bytes_est = est_size + 20 * cc

        await self.db.batch(
            [
                Stmt("DELETE FROM approvals WHERE document_id = ?", (doc_id,)),
                Stmt("DELETE FROM document_signatures WHERE document_id = ? AND kind = 'cosign'", (doc_id,)),
                Stmt(
                    "UPDATE documents SET status = ?, profile_id = ?, policy_version = ?, combiner = ?, padding_mode = ?, "
                    "manifest_json = ?, manifest_hash_hex = ?, chunk_size = ?, chunk_count = ?, "
                    "nonce_prefix_b64u = ?, prepared_at = ? WHERE id = ?",
                    (
                        next_status,
                        chosen_pid,
                        policy.version,
                        combiner,
                        padding_mode,
                        m_bytes.decode("utf-8"),
                        m_hash_hex,
                        self.settings.chunk_size_bytes,
                        cc,
                        nonce_prefix_b64u,
                        now,
                        doc_id,
                    ),
                ),
                Stmt("DELETE FROM risk_assessments WHERE document_id = ?", (doc_id,)),
                Stmt(
                    "INSERT INTO risk_assessments (id, document_id, model_version, document_type, shelf_life_years, "
                    "urgency, size_bytes, tier, recommended_profile_id, chosen_profile_id, compliant, enforcement, "
                    "metrics_source, assessment_json, assessed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        new_id(),
                        doc_id,
                        int(risk_res["model_version"]),
                        doc["document_type"],
                        int(risk_res["mosca"]["x_years"]),
                        urgency,
                        int(doc["size_bytes"]),
                        int(risk_res["mosca"]["tier"]),
                        risk_res["recommended_profile_id"],
                        chosen_pid,
                        compliant,
                        self.settings.risk_enforcement,
                        risk_res["metrics_source"],
                        canonical_json(risk_res).decode("utf-8"),
                        now,
                    ),
                ),
            ]
        )
        await self.audit.append(
            "document.prepared",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="document",
            entity_id=doc_id,
            payload={
                "profile_id": chosen_pid,
                "policy_version": policy.version,
                "recipients": len(unique_recs),
                "approval_required": approval_obj is not None,
            },
        )
        return {
            "document": await self.get_document_out(doc_id, user),
            "manifest_hash_hex": m_hash_hex,
            "size_preview": {
                "payload_bytes": payload_bytes_est,
                "header_bytes": len(m_bytes) + 1200 * len(unique_recs),
                "package_bytes": payload_bytes_est + len(m_bytes) + 1200 * len(unique_recs),
                "overhead_bytes": max(0, payload_bytes_est - int(doc["size_bytes"])) + len(m_bytes),
                "per_recipient_wrap_bytes": 1830 if chosen_pid == 2 else 300,
            },
            "approval_required": approval_obj is not None,
            "approval": approval_obj,
            "reasons": reasons,
            "risk": risk_res,
        }

    async def send_document(self, *, doc_id: str, user: dict[str, Any]) -> dict[str, Any]:
        lock = self._lock_for(doc_id)
        async with lock:
            doc = await self.db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
            if doc is None or doc["sender_institution_id"] != user["institution_id"]:
                raise ApiError("NOT_FOUND", "Document not found.")
            if doc["status"] != "READY":
                raise ApiError("INVALID_STATE", f"Document must be READY to send (currently {doc['status']}).")

            manifest = json.loads(doc["manifest_json"])
            m_bytes, m_hash_hex = manifest_bytes_and_hash(manifest)
            m_hash = hex_decode(m_hash_hex, 32)
            profile_id = int(manifest["profile"]["id"])
            policy_ver = int(manifest["policy_version"])
            profile = get_profile(profile_id)
            now_dt = utc_now()
            now = utc_now_iso()

            # Policy & staleness checks
            cur_pol = policy_in_force(await self._load_policies(), now)
            if cur_pol.version != policy_ver:
                raise ApiError("POLICY_CHANGED", "Security policy changed after prepare. Prepare again.")
            prep_dt = parse_iso(doc["prepared_at"])
            if now_dt - prep_dt > timedelta(hours=self.settings.manifest_max_age_hours):
                raise ApiError("MANIFEST_STALE", "Prepared manifest expired. Prepare again.")

            # Require sender sig keys unlocked
            sender_key_ids: list[str] = manifest["sender"]["key_ids"]
            sender_secrets: list[tuple[str, bytes]] = []
            missing_locked: list[str] = []
            for kid in sender_key_ids:
                try:
                    sk = self.vault.get_secret(user["id"], kid)
                    sender_secrets.append((kid, sk))
                except KeyLockedError:
                    missing_locked.append(kid)
            if missing_locked:
                raise KeyLockedError(missing_locked)

            # Read draft and verify hash
            t0 = time.perf_counter()
            draft_path = (Path(self.settings.draft_storage_dir).resolve() / doc["draft_path"]).resolve()
            plaintext = await asyncio.to_thread(draft_path.read_bytes)
            if sha256(plaintext).hex() != doc["sha256_hex"]:
                raise ApiError("INTERNAL_ERROR", "Draft file integrity check failed.")
            t_hash = (time.perf_counter() - t0) * 1000

            # Encrypt payload chunks (E4)
            t1 = time.perf_counter()
            dek = os.urandom(32)
            nonce_prefix = b64u_decode(manifest["payload"]["nonce_prefix_b64u"])
            pt_to_encrypt = plaintext
            if manifest.get("padding") == "padme":
                from pqdx_core.padme import padme_frame
                pt_to_encrypt = padme_frame(plaintext)
            chunks = split_plaintext(pt_to_encrypt, int(manifest["payload"]["chunk_size"]))
            payload = b"".join(encrypt_chunks(dek, nonce_prefix, doc_id, m_hash, chunks))
            payload_sha = sha256(payload).hex()
            t_enc = (time.perf_counter() - t1) * 1000

            # Sign manifest (origin)
            t2 = time.perf_counter()
            origin_sigs = await asyncio.to_thread(
                sign_components,
                self.registry,
                profile,
                sender_secrets,
                b"manifest/v2",
                ctx_manifest(profile_id, policy_ver, doc_id),
                m_bytes,
            )
            sig_entries = [
                {
                    "kind": "origin",
                    "component_index": c.component_index,
                    "algorithm": c.algorithm,
                    "key_id": c.key_id,
                    "signature_b64u": c.signature_b64u,
                }
                for c in origin_sigs
            ]
            t_sign = (time.perf_counter() - t2) * 1000

            # Wrap DEK per recipient (+ sender copy if covered)
            t3 = time.perf_counter()
            wrap_entries: list[dict[str, Any]] = []
            wrap_stmts: list[Stmt] = []
            rec_stmts: list[Stmt] = []
            delivered_ids: list[str] = []

            async def _wrap_for(inst_id: str, kem_ids: list[str], is_sender: bool) -> dict[str, Any]:
                cts: list[bytes] = []
                sss: list[bytes] = []
                pks: list[bytes] = []
                for i, kid in enumerate(kem_ids):
                    krow = await self.db.fetch_one(
                        "SELECT public_key_b64u, status FROM keys WHERE id = ?", (kid,)
                    )
                    if krow is None or krow["status"] != "active":
                        raise ApiError("KEY_NOT_USABLE", f"Recipient key {kid} is not active.")
                    pk = b64u_decode(krow["public_key_b64u"])
                    pks.append(pk)
                    ct, ss = self.registry.get_kem(profile.kem[i]).encaps(pk)
                    cts.append(ct)
                    sss.append(ss)
                doc_combiner = str(doc["combiner"] or DEFAULT_COMBINER)
                kek = derive_kek_with_combiner(
                    doc_combiner,
                    sss,
                    profile.name,
                    doc_id,
                    user["institution_id"],
                    inst_id,
                    kem_ids[0],
                    cts,
                    pks,
                    kem_algs=profile.kem,
                    allow_lab_only=False,
                )
                wnonce = os.urandom(12)
                wdek = wrap_dek(kek, dek, doc_id, inst_id, wnonce)
                ct_b64u = [b64u_encode(c) for c in cts]
                wrap_stmts.append(
                    Stmt(
                        "INSERT INTO key_wraps (id, document_id, recipient_institution_id, is_sender_copy, "
                        "generation, profile_id, combiner, kem_key_ids_json, kem_algorithms_json, kem_ciphertexts_json, "
                        "wrap_nonce_b64u, wrapped_dek_b64u, is_current, created_at) "
                        "VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                        (
                            new_id(),
                            doc_id,
                            inst_id,
                            1 if is_sender else 0,
                            profile_id,
                            doc_combiner,
                            json.dumps(kem_ids),
                            json.dumps(list(profile.kem)),
                            json.dumps(ct_b64u),
                            b64u_encode(wnonce),
                            b64u_encode(wdek),
                            now,
                        ),
                    )
                )
                return {
                    "recipient_institution_id": inst_id,
                    "combiner": doc_combiner,
                    "kem_key_ids": kem_ids,
                    "kem_algorithms": list(profile.kem),
                    "kem_ciphertexts_b64u": ct_b64u,
                    "wrap_nonce_b64u": b64u_encode(wnonce),
                    "wrapped_dek_b64u": b64u_encode(wdek),
                }

            for r in manifest["recipients"]:
                rid = r["institution_id"]
                delivered_ids.append(rid)
                wrap_entries.append(await _wrap_for(rid, r["kem_key_ids"], False))
                rec_stmts.append(
                    Stmt(
                        "INSERT INTO document_recipients (document_id, recipient_institution_id, recipient_key_ids_json, "
                        "status, delivered_at) VALUES (?, ?, ?, 'DELIVERED', ?)",
                        (doc_id, rid, json.dumps(r["kem_key_ids"]), now),
                    )
                )

            # A8: Store sender-copy wrap so sender can add new recipients post-send
            sender_kem_ids: list[str] = []
            for kalg in profile.kem:
                skr = await self.db.fetch_one(
                    "SELECT id FROM keys WHERE institution_id = ? AND purpose = 'kem' "
                    "AND algorithm = ? AND status = 'active' ORDER BY created_at DESC LIMIT 1",
                    (user["institution_id"], kalg),
                )
                if skr is None:
                    sender_kem_ids = []
                    break
                sender_kem_ids.append(skr["id"])
            if sender_kem_ids:
                await _wrap_for(user["institution_id"], sender_kem_ids, True)
            t_wrap = (time.perf_counter() - t3) * 1000

            # Build and store package v2 (including any A3 officer cosignatures)
            t4 = time.perf_counter()
            cosig_entries = await load_cosignatures(self.db, doc_id, manifest)
            header = {
                "manifest": manifest,
                "signatures": sig_entries,
                "cosignatures": cosig_entries,
                "key_wraps": wrap_entries,
                "batch_proof": None,
                "record_header": None,
            }
            pkg_bytes = build_package(profile_id=profile_id, policy_version=policy_ver, header=header, payload=payload)
            pkg_sha = sha256(pkg_bytes).hex()
            obj_key = f"packages/{user['institution_id']}/{doc_id}.pqdx"
            await self.storage.put(obj_key, pkg_bytes)
            t_store = (time.perf_counter() - t4) * 1000

            sig_stmts = [
                Stmt(
                    "INSERT INTO document_signatures (id, document_id, kind, signer_institution_id, signer_user_id, "
                    "component_index, algorithm, key_id, signature_b64u, signed_message_hash_hex, created_at) "
                    "VALUES (?, ?, 'origin', ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        new_id(),
                        doc_id,
                        user["institution_id"],
                        user["id"],
                        c.component_index,
                        c.algorithm,
                        c.key_id,
                        c.signature_b64u,
                        m_hash_hex,
                        now,
                    ),
                )
                for c in origin_sigs
            ]
            alert_stmts = [
                Stmt(
                    "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
                    "VALUES (?, ?, 'info', 'NEW_DOCUMENT', ?, ?, ?)",
                    (
                        new_id(),
                        rid,
                        f"New document from {user['institution_name']}: {doc['title']}",
                        json.dumps({"document_id": doc_id}),
                        now,
                    ),
                )
                for rid in delivered_ids
            ]

            try:
                await self.db.batch(
                    [
                        Stmt(
                            MARK_SENT_SQL,
                            (now, obj_key, len(pkg_bytes), pkg_sha, payload_sha, doc_id),
                        ),
                        *rec_stmts,
                        *wrap_stmts,
                        *sig_stmts,
                        *alert_stmts,
                    ]
                )
            except CloudUnavailable:
                # The record may have been saved, so the package must stay
                raise
            except Exception as exc:
                await self.storage.delete(obj_key)
                if is_replay_error(exc):
                    raise ApiError("PACKAGE_REPLAY", "Identical package already exists.") from exc
                raise

            draft_path.unlink(missing_ok=True)
            await self.audit.append(
                "document.sent",
                actor_user_id=user["id"],
                actor_institution_id=user["institution_id"],
                entity_type="document",
                entity_id=doc_id,
                payload={"profile_id": profile_id, "recipients": delivered_ids, "package_bytes": len(pkg_bytes)},
            )
            return {
                "document_id": doc_id,
                "sent_at": now,
                "recipients": delivered_ids,
                "package_bytes": len(pkg_bytes),
                "overhead_bytes": len(pkg_bytes) - int(doc["size_bytes"]),
                "timings_ms": {
                    "hash": round(t_hash, 2),
                    "encrypt": round(t_enc, 2),
                    "sign": round(t_sign, 2),
                    "wrap": round(t_wrap, 2),
                    "store": round(t_store, 2),
                },
            }

    async def list_documents(self, *, user: dict[str, Any], box: str, limit: int = 25, offset: int = 0) -> dict[str, Any]:
        if box == "outbox":
            total_row = await self.db.fetch_one(
                "SELECT COUNT(*) AS c FROM documents WHERE sender_institution_id = ?",
                (user["institution_id"],),
            )
            rows = await self.db.fetch_all(
                "SELECT d.id, d.title, d.document_type, d.kind, d.status, d.profile_id, d.size_bytes, "
                "d.created_at, d.sent_at FROM documents d WHERE d.sender_institution_id = ? "
                "ORDER BY d.created_at DESC LIMIT ? OFFSET ?",
                (user["institution_id"], limit, offset),
            )
            items = [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "document_type": r["document_type"],
                    "kind": r["kind"],
                    "status": r["status"],
                    "counterparty": None,
                    "profile": {"id": r["profile_id"], "name": get_profile(int(r["profile_id"])).name} if r["profile_id"] else None,
                    "recipient_status": None,
                    "size_bytes": int(r["size_bytes"]),
                    "created_at": r["created_at"],
                    "sent_at": r["sent_at"],
                    "approvals": None,
                    "receipt_state": "none",
                }
                for r in rows
            ]
        else:
            total_row = await self.db.fetch_one(
                "SELECT COUNT(*) AS c FROM document_recipients WHERE recipient_institution_id = ?",
                (user["institution_id"],),
            )
            rows = await self.db.fetch_all(
                "SELECT d.id, d.title, d.document_type, d.kind, d.status, d.profile_id, d.size_bytes, "
                "d.created_at, d.sent_at, r.status AS recipient_status, "
                "i.id AS sender_id, i.slug AS sender_slug, i.name AS sender_name "
                "FROM document_recipients r "
                "JOIN documents d ON d.id = r.document_id "
                "JOIN institutions i ON i.id = d.sender_institution_id "
                "WHERE r.recipient_institution_id = ? ORDER BY r.delivered_at DESC LIMIT ? OFFSET ?",
                (user["institution_id"], limit, offset),
            )
            items = [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "document_type": r["document_type"],
                    "kind": r["kind"],
                    "status": r["status"],
                    "counterparty": {"id": r["sender_id"], "slug": r["sender_slug"], "name": r["sender_name"]},
                    "profile": {"id": r["profile_id"], "name": get_profile(int(r["profile_id"])).name} if r["profile_id"] else None,
                    "recipient_status": r["recipient_status"],
                    "size_bytes": int(r["size_bytes"]),
                    "created_at": r["created_at"],
                    "sent_at": r["sent_at"],
                    "approvals": None,
                    "receipt_state": "none",
                }
                for r in rows
            ]
        return {"items": items, "total": int((total_row or {})["c"]), "limit": limit, "offset": offset}

    async def get_document_out(self, doc_id: str, user: dict[str, Any]) -> dict[str, Any]:
        doc = await self.db.fetch_one(
            "SELECT d.*, i.slug AS sender_slug, i.name AS sender_name "
            "FROM documents d JOIN institutions i ON i.id = d.sender_institution_id WHERE d.id = ?",
            (doc_id,),
        )
        if doc is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        is_sender = doc["sender_institution_id"] == user["institution_id"]
        rec_row = await self.db.fetch_one(
            "SELECT * FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
            (doc_id, user["institution_id"]),
        )
        is_recipient = rec_row is not None
        if not is_sender and not is_recipient and user["role"] != "platform_admin":
            raise ApiError("NOT_FOUND", "Document not found.")

        if is_sender or user["role"] == "platform_admin":
            rec_rows = await self.db.fetch_all(
                "SELECT r.*, i.slug AS inst_slug, i.name AS inst_name "
                "FROM document_recipients r JOIN institutions i ON i.id = r.recipient_institution_id "
                "WHERE r.document_id = ?",
                (doc_id,),
            )
        else:
            rec_rows = await self.db.fetch_all(
                "SELECT r.*, i.slug AS inst_slug, i.name AS inst_name "
                "FROM document_recipients r JOIN institutions i ON i.id = r.recipient_institution_id "
                "WHERE r.document_id = ? AND r.recipient_institution_id = ?",
                (doc_id, user["institution_id"]),
            )
        recipients = [
            {
                "institution": {"id": r["recipient_institution_id"], "slug": r["inst_slug"], "name": r["inst_name"]},
                "status": r["status"],
                "delivered_at": r["delivered_at"],
                "accepted_at": r["accepted_at"],
                "rejected_at": r["rejected_at"],
                "reject_reason": r["reject_reason"],
                "last_downloaded_at": r["last_downloaded_at"],
                "receipt": None,
            }
            for r in rec_rows
        ]
        prof = {"id": doc["profile_id"], "name": get_profile(int(doc["profile_id"])).name} if doc["profile_id"] else None
        return {
            "id": doc["id"],
            "kind": doc["kind"],
            "title": doc["title"],
            "document_type": doc["document_type"],
            "original_filename": doc["original_filename"],
            "mime_type": doc["mime_type"],
            "size_bytes": int(doc["size_bytes"]),
            "sha256_hex": doc["sha256_hex"],
            "status": doc["status"],
            "sender": {"id": doc["sender_institution_id"], "slug": doc["sender_slug"], "name": doc["sender_name"]},
            "profile": prof,
            "policy_version": doc["policy_version"],
            "created_at": doc["created_at"],
            "prepared_at": doc["prepared_at"],
            "sent_at": doc["sent_at"],
            "revoked_at": doc["revoked_at"],
            "revoke_reason": doc["revoke_reason"],
            "package_size_bytes": doc["package_size_bytes"],
            "chunk_size": doc["chunk_size"],
            "chunk_count": doc["chunk_count"],
            "recipients": recipients,
            "approval": None,
            "batch": None,
            "has_evidence": False,
            "seal_status": "unsealed",
            "my_role": "sender" if is_sender else ("recipient" if is_recipient else "observer"),
            "draft_available": doc["draft_path"] is not None,
        }

    async def accept_document(self, doc_id: str, user: dict[str, Any]) -> dict[str, Any]:
        doc = await self.db.fetch_one("SELECT status FROM documents WHERE id = ?", (doc_id,))
        if doc is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        if doc["status"] == "REVOKED":
            raise ApiError("DOCUMENT_REVOKED", "This document has been revoked by the sender.")
        rec = await self.db.fetch_one(
            "SELECT status FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
            (doc_id, user["institution_id"]),
        )
        if rec is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        if rec["status"] != "DELIVERED":
            raise ApiError("INVALID_STATE", f"Cannot accept document in status {rec['status']}.")
        now = utc_now_iso()
        await self.db.execute(
            "UPDATE document_recipients SET status = 'ACCEPTED', accepted_at = ? "
            "WHERE document_id = ? AND recipient_institution_id = ?",
            (now, doc_id, user["institution_id"]),
        )
        await self.audit.append(
            "document.accepted",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="document",
            entity_id=doc_id,
        )
        return await self.get_document_out(doc_id, user)

    async def reject_document(self, doc_id: str, user: dict[str, Any], reason: str) -> dict[str, Any]:
        rec = await self.db.fetch_one(
            "SELECT status FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
            (doc_id, user["institution_id"]),
        )
        if rec is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        if rec["status"] != "DELIVERED":
            raise ApiError("INVALID_STATE", f"Cannot reject document in status {rec['status']}.")
        now = utc_now_iso()
        await self.db.execute(
            "UPDATE document_recipients SET status = 'REJECTED', rejected_at = ?, reject_reason = ? "
            "WHERE document_id = ? AND recipient_institution_id = ?",
            (now, reason.strip(), doc_id, user["institution_id"]),
        )
        await self.audit.append(
            "document.rejected",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="document",
            entity_id=doc_id,
            payload={"reason": reason.strip()},
        )
        return await self.get_document_out(doc_id, user)

    async def _build_verify_context(self, doc: dict[str, Any], user: dict[str, Any]) -> tuple[VerifyContext, dict[str, Any]]:
        wrap = await self.db.fetch_one(
            "SELECT * FROM key_wraps WHERE document_id = ? AND recipient_institution_id = ? AND is_current = 1",
            (doc["id"], user["institution_id"]),
        )
        kem_secrets: list[bytes] = []
        kem_pks: list[bytes] = []
        wrap_dict: dict[str, Any] | None = None
        if wrap is not None:
            kem_ids = json.loads(wrap["kem_key_ids_json"])
            locked: list[str] = []
            for kid in kem_ids:
                try:
                    kem_secrets.append(self.vault.get_secret(user["id"], kid))
                except KeyLockedError:
                    locked.append(kid)
                krow = await self.db.fetch_one("SELECT public_key_b64u FROM keys WHERE id = ?", (kid,))
                kem_pks.append(b64u_decode(krow["public_key_b64u"]) if krow else b"")
            if locked:
                raise KeyLockedError(locked)
            wrap_dict = {
                "profile_id": int(wrap["profile_id"]),
                "generation": int(wrap["generation"]),
                "combiner": str(wrap.get("combiner") or DEFAULT_COMBINER),
                "kem_key_ids": kem_ids,
                "kem_algorithms": json.loads(wrap["kem_algorithms_json"]),
                "kem_ciphertexts_b64u": json.loads(wrap["kem_ciphertexts_json"]),
                "wrap_nonce_b64u": wrap["wrap_nonce_b64u"],
                "wrapped_dek_b64u": wrap["wrapped_dek_b64u"],
            }

        witness_chain: list[dict[str, Any]] = []
        if wrap is not None and int(wrap["generation"]) > 1 and wrap["migration_id"]:
            mig_row = await self.db.fetch_one(
                "SELECT report_json FROM envelope_migrations WHERE id = ?",
                (wrap["migration_id"],),
            )
            w_sigs = await self.db.fetch_all(
                "SELECT component_index, algorithm, key_id, signature_b64u FROM document_signatures "
                "WHERE document_id = ? AND kind = 'witness' AND migration_id = ? ORDER BY component_index ASC",
                (doc["id"], wrap["migration_id"]),
            )
            if mig_row and mig_row["report_json"] and w_sigs:
                rep_data = json.loads(mig_row["report_json"])
                w_body = (rep_data.get("witness_bodies") or {}).get(doc["id"])
                if w_body is not None:
                    witness_chain.append({"body": w_body, "signatures": list(w_sigs)})

        # Directory snapshot
        all_keys = await self.db.fetch_all(
            "SELECT k.*, r.effective_at AS revoked_effective_at "
            "FROM keys k LEFT JOIN revocations r ON r.entity_type = 'key' AND r.entity_id = k.id"
        )
        dir_keys: dict[str, dict[str, Any]] = {}
        for kr in all_keys:
            dir_keys[kr["id"]] = {
                **kr,
                "entry": build_directory_entry(kr),
            }
        admin_key = await self.db.fetch_one(
            "SELECT algorithm, public_key_b64u FROM keys WHERE institution_id = ? AND purpose = 'admin_sig' AND status = 'active' "
            "ORDER BY created_at DESC LIMIT 1",
            (PLATFORM_INST_ID,),
        )
        admin_pk = b64u_decode(admin_key["public_key_b64u"]) if admin_key else b""
        admin_alg = str(admin_key["algorithm"]) if admin_key else "ML-DSA-65"

        sender_inst = await self.db.fetch_one(
            "SELECT status, name FROM institutions WHERE id = ?", (doc["sender_institution_id"],)
        )
        rev_doc = await self.db.fetch_one(
            "SELECT id FROM revocations WHERE entity_type = 'document' AND entity_id = ?", (doc["id"],)
        )
        pkg_key = (
            wrap["package_object_key"]
            if (wrap is not None and wrap.get("package_object_key"))
            else doc["package_object_key"]
        )
        expected_payload_sha = (
            wrap["payload_sha256_hex"]
            if (wrap is not None and wrap.get("payload_sha256_hex"))
            else doc["payload_sha256_hex"]
        )
        try:
            pkg_bytes: bytes | None = await self.storage.get(pkg_key)
        except FileNotFoundError:
            pkg_bytes = None
        add_rows = await self.db.fetch_all(
            "SELECT addendum_json, signatures_json FROM recipient_addenda WHERE document_id = ? ORDER BY created_at ASC",
            (doc["id"],),
        )
        addenda_list = [
            {"addendum": json.loads(ar["addendum_json"]), "signatures": json.loads(ar["signatures_json"])}
            for ar in add_rows
        ]
        vctx = VerifyContext(
            package_bytes=pkg_bytes or b"",
            stored_manifest_json=doc["manifest_json"],
            stored_payload_sha256_hex=expected_payload_sha,
            verifying_institution_id=user["institution_id"],
            sender_institution_status=str(sender_inst["status"]) if sender_inst else "unknown",
            document_status=doc["status"],
            document_revoked=rev_doc is not None,
            sent_at=doc["sent_at"],
            policies=await self._load_policies(),
            directory_keys=dir_keys,
            admin_public_key=admin_pk,
            admin_algorithm=admin_alg,
            current_wrap=wrap_dict,
            recipient_kem_secrets=kem_secrets,
            recipient_kem_public_keys=kem_pks,
            addenda=addenda_list,
            witness_chain=witness_chain,
            now_iso=utc_now_iso(),
        )
        return vctx, {"sender_name": sender_inst["name"] if sender_inst else "Sender"}

    async def _report_missing_package(self, doc: dict[str, Any], report: VerifyReport) -> None:
        """Say plainly that the stored package is gone, and alert the sender's institution."""
        report.checks[0] = replace(report.checks[0], detail="The package is missing from storage.")
        await self.db.execute(
            "INSERT INTO alerts (id, institution_id, severity, kind, message, detail_json, created_at) "
            "VALUES (?, ?, 'critical', 'PACKAGE_MISSING', ?, ?, ?)",
            (
                new_id(),
                doc["sender_institution_id"],
                f"The stored package of '{doc['title']}' is missing.",
                json.dumps({"document_id": doc["id"]}),
                utc_now_iso(),
            ),
        )

    async def verify_document(self, doc_id: str, user: dict[str, Any]) -> dict[str, Any]:
        doc = await self.db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
        if doc is None or doc["status"] not in ("SENT", "REVOKED"):
            raise ApiError("NOT_FOUND", "Document not found.")
        rec = await self.db.fetch_one(
            "SELECT status FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
            (doc_id, user["institution_id"]),
        )
        if rec is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        if rec["status"] not in ("ACCEPTED", "VERIFIED", "VERIFICATION_FAILED", "VERIFIED_WITH_RECEIPT"):
            raise ApiError("INVALID_STATE", "Accept the document before verifying it.")

        vctx, meta = await self._build_verify_context(doc, user)
        t0 = time.perf_counter()
        report = await asyncio.to_thread(verify_package, self.registry, vctx)
        dur = (time.perf_counter() - t0) * 1000
        if not vctx.package_bytes:
            await self._report_missing_package(doc, report)
        profile = get_profile(int(doc["profile_id"]))
        summary = format_summary_sentence(
            report.overall,
            meta["sender_name"],
            doc["sent_at"][:16].replace("T", " "),
            list(profile.sig),
            report.checks,
        )
        vid = new_id()
        now = utc_now_iso()
        checks_json = [c.to_dict() for c in report.checks]
        report_obj = {
            "profile": profile.name,
            "algorithms": {"kem": list(profile.kem), "sig": list(profile.sig)},
            "sent_at": doc["sent_at"],
            "policy_version": doc["policy_version"],
            "summary": summary,
            "checks": checks_json,
        }
        next_status = "VERIFIED" if report.overall == "verified" else "VERIFICATION_FAILED"
        await self.db.batch(
            [
                Stmt(
                    "INSERT INTO verification_results (id, document_id, recipient_institution_id, verifier_user_id, "
                    "performed_at, overall, checks_json, report_json, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        vid,
                        doc_id,
                        user["institution_id"],
                        user["id"],
                        now,
                        report.overall,
                        json.dumps(checks_json),
                        json.dumps(report_obj),
                        round(dur, 2),
                    ),
                ),
                Stmt(
                    "UPDATE document_recipients SET status = ?, last_verification_id = ? "
                    "WHERE document_id = ? AND recipient_institution_id = ? "
                    "AND status IN ('ACCEPTED', 'VERIFIED', 'VERIFICATION_FAILED')",
                    (next_status, vid, doc_id, user["institution_id"]),
                ),
            ]
        )
        await self.audit.append(
            "document.verified" if report.overall == "verified" else "document.verification_failed",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="document",
            entity_id=doc_id,
            payload={"overall": report.overall, "duration_ms": int(round(dur))},
        )
        return {
            "verification_id": vid,
            "overall": report.overall,
            "performed_at": now,
            "duration_ms": round(dur, 2),
            "summary": summary,
            "checks": checks_json,
            "report": report_obj,
        }

    async def get_latest_report(self, doc_id: str, user: dict[str, Any]) -> dict[str, Any]:
        row = await self.db.fetch_one(
            "SELECT * FROM verification_results WHERE document_id = ? AND recipient_institution_id = ? "
            "ORDER BY performed_at DESC LIMIT 1",
            (doc_id, user["institution_id"]),
        )
        if row is None:
            raise ApiError("NOT_FOUND", "No verification result yet.")
        report_obj = json.loads(row["report_json"])
        return {
            "verification_id": row["id"],
            "overall": row["overall"],
            "performed_at": row["performed_at"],
            "duration_ms": row["duration_ms"],
            "summary": report_obj.get("summary", ""),
            "checks": json.loads(row["checks_json"]),
            "report": report_obj,
        }

    async def decrypt_plaintext(self, doc_id: str, user: dict[str, Any]) -> tuple[bytes, str, str]:
        doc = await self.db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
        if doc is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        if doc["status"] == "REVOKED":
            raise ApiError("DOCUMENT_REVOKED", "This document has been revoked.")
        rec = await self.db.fetch_one(
            "SELECT status, last_verification_id FROM document_recipients WHERE document_id = ? AND recipient_institution_id = ?",
            (doc_id, user["institution_id"]),
        )
        if rec is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        if rec["status"] not in ("VERIFIED", "VERIFIED_WITH_RECEIPT"):
            raise ApiError("VERIFICATION_REQUIRED", "Verify the document before downloading plaintext.")

        vctx, _ = await self._build_verify_context(doc, user)
        if not vctx.package_bytes:
            raise ApiError("PACKAGE_INVALID", "The package is missing from storage.")
        pkg = parse_package(vctx.package_bytes)
        manifest = pkg.header["manifest"]
        wrap = vctx.current_wrap
        assert wrap is not None
        wrap_prof = get_profile(int(wrap["profile_id"]))
        cts = [b64u_decode(c) for c in wrap["kem_ciphertexts_b64u"]]
        sss = [
            self.registry.get_kem(wrap_prof.kem[i]).decaps(vctx.recipient_kem_secrets[i], cts[i])
            for i in range(len(wrap_prof.kem))
        ]
        sender_for_kek = (
            user["institution_id"]
            if int(wrap.get("generation", 1)) > 1
            else manifest["sender"]["institution_id"]
        )
        kek = derive_kek_with_combiner(
            str(wrap.get("combiner") or DEFAULT_COMBINER),
            sss,
            wrap_prof.name,
            doc_id,
            sender_for_kek,
            user["institution_id"],
            wrap["kem_key_ids"][0],
            cts,
            vctx.recipient_kem_public_keys,
            kem_algs=wrap_prof.kem,
            allow_lab_only=False,
        )
        dek = unwrap_dek(
            kek,
            b64u_decode(wrap["wrapped_dek_b64u"]),
            doc_id,
            user["institution_id"],
            b64u_decode(wrap["wrap_nonce_b64u"]),
        )
        nonce_prefix = b64u_decode(manifest["payload"]["nonce_prefix_b64u"])
        m_hash = hex_decode(doc["manifest_hash_hex"], 32)
        plaintext = b"".join(
            decrypt_chunks(dek, nonce_prefix, doc_id, m_hash, pkg.payload, int(manifest["payload"]["chunk_count"]))
        )
        if manifest.get("padding") == "padme":
            from pqdx_core.padme import padme_unframe
            plaintext = padme_unframe(plaintext)
        await self.audit.append(
            "document.downloaded_plaintext",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="document",
            entity_id=doc_id,
        )
        return plaintext, doc["original_filename"], doc["mime_type"]

    async def revoke_document(
        self, doc_id: str, user: dict[str, Any], reason: str, note: str | None, confirm_text: str
    ) -> dict[str, Any]:
        if confirm_text != "REVOKE":
            raise ApiError("VALIDATION_ERROR", "Type REVOKE to confirm document revocation.")
        doc = await self.db.fetch_one("SELECT * FROM documents WHERE id = ?", (doc_id,))
        if doc is None:
            raise ApiError("NOT_FOUND", "Document not found.")
        if doc["sender_institution_id"] != user["institution_id"] and user["role"] != "platform_admin":
            raise ApiError("FORBIDDEN", "Only the sender institution or platform admin can revoke this document.")
        if doc["status"] == "REVOKED":
            raise ApiError("INVALID_STATE", "Document is already revoked.")
        now = utc_now_iso()
        await self.db.batch(
            [
                Stmt(
                    "INSERT INTO revocations (id, entity_type, entity_id, reason, note, effective_at, revoked_at, revoked_by_user_id) "
                    "VALUES (?, 'document', ?, ?, ?, ?, ?, ?)",
                    (new_id(), doc_id, reason, note, now, now, user["id"]),
                ),
                Stmt(
                    "UPDATE documents SET status = 'REVOKED', revoked_at = ?, revoke_reason = ?, draft_path = NULL WHERE id = ?",
                    (now, reason, doc_id),
                ),
            ]
        )
        if doc["draft_path"]:
            p = (Path(self.settings.draft_storage_dir).resolve() / doc["draft_path"]).resolve()
            p.unlink(missing_ok=True)
        await self.key_svc.issue_status_list()
        await self.audit.append(
            "document.revoked",
            actor_user_id=user["id"],
            actor_institution_id=user["institution_id"],
            entity_type="document",
            entity_id=doc_id,
            payload={"reason": reason},
        )
        return await self.get_document_out(doc_id, user)

    async def get_timeline(self, doc_id: str, user: dict[str, Any]) -> list[dict[str, Any]]:
        # Ensure caller can view document
        await self.get_document_out(doc_id, user)
        rows = await self.db.fetch_all(
            "SELECT ts, event_type, actor_user_id, payload_json FROM audit_log "
            "WHERE entity_type = 'document' AND entity_id = ? ORDER BY seq ASC",
            (doc_id,),
        )
        return [
            {
                "at": r["ts"],
                "event_type": r["event_type"],
                "actor": r["actor_user_id"],
                "detail": r["event_type"].replace(".", " · "),
            }
            for r in rows
        ]
