"""backend/app/services/key_service.py - key lifecycle, signed directory, status lists, and transparency log."""
import asyncio
import json
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

from pqdx_core.algorithms import ALGORITHM_FAMILY, KEM_NAMES, SIG_NAMES, AlgorithmRegistry
from pqdx_core.canonical import b64u_decode, b64u_encode, canonical_json
from pqdx_core.keyfile import encrypt_keyfile
from pqdx_core.merkle import root_from_leaf_hashes
from pqdx_core.profiles import PROFILES, is_profile_enabled
from pqdx_core.signing import (
    compute_fingerprint_hex,
    ctx_key_entry,
    ctx_status_list,
    ctx_sth,
    format_fingerprint_grouped,
    sign_single,
    verify_single,
)
from pqdx_core.tlog import build_sth_body, build_tlog_event, tlog_leaf_hash

from ..cloud.client import CloudUnavailable
from ..config import Settings
from ..core.clock import format_iso, utc_now, utc_now_iso
from ..core.errors import ApiError
from ..core.ids import new_id
from ..db.base import Database, Stmt
from .audit_service import AuditService
from .key_vault import KeyVault

PLATFORM_INST_ID = "00000000-0000-4000-8000-000000000001"


def build_directory_entry(row: dict[str, Any]) -> dict[str, Any]:
    """Build the immutable signed directory entry object (section 5.0.10)."""
    return {
        "key_id": row["id"],
        "institution_id": row["institution_id"],
        "owner_user_id": row["owner_user_id"],
        "purpose": row["purpose"],
        "algorithm": row["algorithm"],
        "public_key_b64u": row["public_key_b64u"],
        "fingerprint_hex": row["fingerprint_hex"],
        "valid_from": row["valid_from"],
        "valid_until": row["valid_until"],
        "supersedes_key_id": row["supersedes_key_id"],
    }


class KeyService:
    """Manages key generation, rotation, revocation, directory verification, and tlog appends."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        registry: AlgorithmRegistry,
        vault: KeyVault,
        audit: AuditService,
    ) -> None:
        self.db = db
        self.settings = settings
        self.registry = registry
        self.vault = vault
        self.audit = audit
        self.tlog_lock = asyncio.Lock()

    async def _get_platform_key_row(self, purpose: str) -> dict[str, Any] | None:
        return await self.db.fetch_one(
            "SELECT id, institution_id, purpose, algorithm, public_key_b64u, fingerprint_hex, key_file_path "
            "FROM keys WHERE institution_id = ? AND purpose = ? AND status = 'active' "
            "ORDER BY created_at DESC LIMIT 1",
            (PLATFORM_INST_ID, purpose),
        )

    def _write_keyfile_atomic(self, rel_path: str, doc: dict[str, Any]) -> Path:
        root = Path(self.settings.keystore_dir).resolve()
        target = (root / rel_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        tmp = target.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        tmp.replace(target)
        return target

    async def _tlog_append_stmts(self, event_obj: dict[str, Any], key_id: str, inst_id: str) -> tuple[int, list[Stmt]]:
        """Build SQL statements inserting a tlog leaf and signed STH (caller holds tlog_lock)."""
        rows = await self.db.fetch_all("SELECT seq, leaf_hash_hex FROM tlog_entries ORDER BY seq ASC")
        leaves = [bytes.fromhex(r["leaf_hash_hex"]) for r in rows]
        seq = len(leaves)
        leaf = tlog_leaf_hash(event_obj)
        leaves.append(leaf)
        root_hex = root_from_leaf_hashes(leaves).hex()
        now = utc_now_iso()

        stmts: list[Stmt] = [
            Stmt(
                "INSERT INTO tlog_entries (seq, event_type, institution_id, key_id, event_json, leaf_hash_hex, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    seq,
                    event_obj["event"],
                    inst_id,
                    key_id,
                    canonical_json(event_obj).decode("utf-8"),
                    leaf.hex(),
                    now,
                ),
            )
        ]

        tlog_key = await self._get_platform_key_row("tlog_sig")
        if tlog_key is not None:
            tlog_sk = self.vault.get_secret("platform", tlog_key["id"])
            sth_body = build_sth_body(seq + 1, root_hex, now)
            sth_bytes = canonical_json(sth_body)
            sth_sig = sign_single(
                self.registry,
                tlog_key["algorithm"],
                tlog_sk,
                b"sth/v2",
                ctx_sth(),
                sth_bytes,
            )
            w_sig: str | None = None
            w_kid: str | None = None
            wit_key = await self._get_platform_key_row("witness_sig")
            if wit_key is not None:
                try:
                    wit_sk = self.vault.get_secret("platform", wit_key["id"])
                    w_sig = sign_single(
                        self.registry,
                        wit_key["algorithm"],
                        wit_sk,
                        b"sth-witness/v2",
                        ctx_sth(),
                        sth_bytes,
                    )
                    w_kid = wit_key["id"]
                except Exception:
                    w_sig = None
                    w_kid = None
            stmts.append(
                Stmt(
                    "INSERT INTO tlog_sth (tree_size, root_hash_hex, timestamp, signature_b64u, signing_key_id, "
                    "witness_signature_b64u, witness_key_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (seq + 1, root_hex, now, sth_sig, tlog_key["id"], w_sig, w_kid),
                )
            )
        return seq, stmts

    async def generate_key(
        self,
        *,
        institution_id: str,
        institution_slug: str,
        owner_user_id: str | None,
        created_by_user_id: str | None,
        purpose: str,
        algorithm: str,
        passphrase: str,
        valid_days: int | None = None,
        is_standby: bool = False,
        supersedes_key_id: str | None = None,
        extra_stmts: list[Stmt] | None = None,
        allow_existing: bool = False,
    ) -> dict[str, Any]:
        """Generate a key pair, encrypt to 0600 keyfile, sign directory entry, and log in tlog."""
        if len(passphrase) < 12:
            raise ApiError("VALIDATION_ERROR", "Passphrase must be at least 12 characters.")
        if purpose == "kem":
            if algorithm not in KEM_NAMES:
                raise ApiError("VALIDATION_ERROR", f"Invalid KEM algorithm: {algorithm}")
            try:
                adapter: Any = self.registry.get_kem(algorithm)
            except LookupError as exc:
                raise ApiError("PROFILE_NOT_AVAILABLE", str(exc)) from exc
        else:
            if algorithm not in SIG_NAMES:
                raise ApiError("VALIDATION_ERROR", f"Invalid signature algorithm: {algorithm}")
            try:
                adapter = self.registry.get_sig(algorithm)
            except LookupError as exc:
                raise ApiError("PROFILE_NOT_AVAILABLE", str(exc)) from exc

        if not allow_existing:
            existing = await self.db.fetch_one(
                "SELECT id FROM keys WHERE institution_id = ? AND COALESCE(owner_user_id, '') = ? "
                "AND purpose = ? AND algorithm = ? AND status = 'active'",
                (institution_id, owner_user_id or "", purpose, algorithm),
            )
            if existing is not None:
                raise ApiError("CONFLICT", f"Active {purpose} key for {algorithm} already exists; use rotate.")

        pk, sk = await asyncio.to_thread(adapter.keygen)
        key_id = new_id()
        pk_b64u = b64u_encode(pk)
        fp_hex = compute_fingerprint_hex(algorithm, pk)
        now_dt = utc_now()
        valid_from = format_iso(now_dt)
        days = valid_days or (
            self.settings.archive_key_validity_days
            if purpose == "archive_sig"
            else self.settings.key_default_validity_days
        )
        valid_until = format_iso(now_dt + timedelta(days=days))

        if purpose == "officer_sig" and owner_user_id:
            rel_path = f"{institution_slug}/officers/{owner_user_id}/{key_id}.keyfile.json"
        else:
            rel_path = f"{institution_slug}/keys/{key_id}.keyfile.json"

        kf_doc = await asyncio.to_thread(
            encrypt_keyfile,
            sk,
            passphrase,
            key_id,
            algorithm,
            purpose,
            time_cost=self.settings.argon2_time_cost,
            memory_kib=self.settings.argon2_memory_kib,
            parallelism=self.settings.argon2_parallelism,
        )
        target_path = self._write_keyfile_atomic(rel_path, kf_doc)

        # Sign directory entry with platform admin_sig (self-signed only when bootstrapping admin_sig)
        entry_row = {
            "id": key_id,
            "institution_id": institution_id,
            "owner_user_id": owner_user_id,
            "purpose": purpose,
            "algorithm": algorithm,
            "public_key_b64u": pk_b64u,
            "fingerprint_hex": fp_hex,
            "valid_from": valid_from,
            "valid_until": valid_until,
            "supersedes_key_id": supersedes_key_id,
        }
        entry_obj = build_directory_entry(entry_row)
        admin_key = await self._get_platform_key_row("admin_sig")
        if admin_key is None and purpose == "admin_sig":
            dir_signing_key_id = key_id
            dir_sig = sign_single(
                self.registry,
                algorithm,
                sk,
                b"key-entry/v2",
                ctx_key_entry(key_id),
                canonical_json(entry_obj),
            )
            # Immediately unlock into platform scope so subsequent keys can be signed
            self.vault._cache[("platform", key_id)] = (sk, None)
        elif admin_key is not None:
            dir_signing_key_id = admin_key["id"]
            admin_sk = self.vault.get_secret("platform", admin_key["id"])
            dir_sig = sign_single(
                self.registry,
                admin_key["algorithm"],
                admin_sk,
                b"key-entry/v2",
                ctx_key_entry(key_id),
                canonical_json(entry_obj),
            )
        else:
            target_path.unlink(missing_ok=True)
            raise ApiError("INTERNAL_ERROR", "Platform admin_sig key is missing.")

        tlog_event_type = "key_rotated" if supersedes_key_id else "key_registered"
        tlog_event = build_tlog_event(
            event=tlog_event_type,
            institution_id=institution_id,
            key_id=key_id,
            fingerprint_hex=fp_hex,
            algorithm=algorithm,
            purpose=purpose,
            valid_until=valid_until,
            supersedes_key_id=supersedes_key_id,
            revocation=None,
            at=valid_from,
        )

        try:
            async with self.tlog_lock:
                # If this key is tlog_sig or witness_sig, unlock before signing/co-signing its own STH
                if purpose in ("tlog_sig", "witness_sig"):
                    self.vault._cache[("platform", key_id)] = (sk, None)
                seq, tlog_stmts = await self._tlog_append_stmts(tlog_event, key_id, institution_id)
                stmts: list[Stmt] = list(extra_stmts or [])
                stmts.append(
                    Stmt(
                        "INSERT INTO keys (id, institution_id, owner_user_id, purpose, algorithm, liboqs_name, "
                        "family, public_key_b64u, fingerprint_hex, key_file_path, status, is_standby, "
                        "valid_from, valid_until, created_at, created_by_user_id, supersedes_key_id, "
                        "directory_signature_b64u, directory_signing_key_id, tlog_leaf_index) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            key_id,
                            institution_id,
                            owner_user_id,
                            purpose,
                            algorithm,
                            getattr(adapter, "liboqs_name", None),
                            ALGORITHM_FAMILY[algorithm],
                            pk_b64u,
                            fp_hex,
                            rel_path,
                            1 if is_standby else 0,
                            valid_from,
                            valid_until,
                            valid_from,
                            created_by_user_id,
                            supersedes_key_id,
                            dir_sig,
                            dir_signing_key_id,
                            seq,
                        ),
                    )
                )
                stmts.extend(tlog_stmts)
                await self.db.batch(stmts)
        except CloudUnavailable:
            # The key may have been registered, so its key file must stay
            raise
        except Exception:
            target_path.unlink(missing_ok=True)
            raise

        await self.audit.append(
            "key.rotated" if supersedes_key_id else "key.generated",
            actor_user_id=created_by_user_id,
            actor_institution_id=institution_id,
            entity_type="key",
            entity_id=key_id,
            payload={"purpose": purpose, "algorithm": algorithm, "tlog_leaf_index": seq},
        )
        return await self.get_key_out(key_id)

    async def shape_key_out(self, row: dict[str, Any], unlocked: dict[str, str | None] | None = None) -> dict[str, Any]:
        admin_key = await self._get_platform_key_row("admin_sig")
        dir_valid = False
        if admin_key is not None:
            admin_pk = b64u_decode(admin_key["public_key_b64u"])
            dir_valid = verify_single(
                self.registry,
                admin_key["algorithm"],
                admin_pk,
                row["directory_signature_b64u"],
                b"key-entry/v2",
                ctx_key_entry(row["id"]),
                canonical_json(build_directory_entry(row)),
            )
        rev = await self.db.fetch_one(
            "SELECT reason, note, effective_at, revoked_at FROM revocations WHERE entity_type = 'key' AND entity_id = ?",
            (row["id"],),
        )
        return {
            "id": row["id"],
            "institution": {
                "id": row["institution_id"],
                "slug": row["institution_slug"],
                "name": row["institution_name"],
            },
            "owner_user_id": row["owner_user_id"],
            "purpose": row["purpose"],
            "algorithm": row["algorithm"],
            "family": row["family"],
            "public_key_b64u": row["public_key_b64u"],
            "fingerprint_hex": row["fingerprint_hex"],
            "fingerprint_grouped": format_fingerprint_grouped(row["fingerprint_hex"]),
            "status": row["status"],
            "is_standby": bool(row["is_standby"]),
            "valid_from": row["valid_from"],
            "valid_until": row["valid_until"],
            "created_at": row["created_at"],
            "retired_at": row["retired_at"],
            "supersedes_key_id": row["supersedes_key_id"],
            "directory_signature_valid": dir_valid,
            "tlog_leaf_index": row["tlog_leaf_index"],
            "revocation": rev,
            "unlocked_until": unlocked.get(row["id"]) if unlocked else None,
        }

    async def get_key_out(self, key_id: str, unlocked: dict[str, str | None] | None = None) -> dict[str, Any]:
        row = await self.db.fetch_one(
            "SELECT k.id, k.institution_id, k.owner_user_id, k.purpose, k.algorithm, k.family, "
            "k.public_key_b64u, k.fingerprint_hex, k.status, k.is_standby, k.valid_from, k.valid_until, "
            "k.created_at, k.retired_at, k.supersedes_key_id, k.directory_signature_b64u, k.tlog_leaf_index, "
            "i.slug AS institution_slug, i.name AS institution_name "
            "FROM keys k JOIN institutions i ON i.id = k.institution_id WHERE k.id = ?",
            (key_id,),
        )
        if row is None:
            raise ApiError("NOT_FOUND", "Key not found.")
        return await self.shape_key_out(row, unlocked)

    async def issue_status_list(self) -> dict[str, Any]:
        """Issue and store a signed key-status list (section C3 / E3)."""
        admin_key = await self._get_platform_key_row("admin_sig")
        if admin_key is None:
            raise ApiError("INTERNAL_ERROR", "Platform admin_sig key not found.")
        admin_sk = self.vault.get_secret("platform", admin_key["id"])

        keys = await self.db.fetch_all(
            "SELECT k.id, k.status, k.valid_from, k.valid_until, r.effective_at AS revoked_effective_at "
            "FROM keys k LEFT JOIN revocations r ON r.entity_type = 'key' AND r.entity_id = k.id "
            "ORDER BY k.created_at ASC"
        )
        rev_docs = await self.db.fetch_all(
            "SELECT entity_id FROM revocations WHERE entity_type = 'document' ORDER BY entity_id ASC"
        )
        sth = await self.db.fetch_one(
            "SELECT tree_size, root_hash_hex FROM tlog_sth ORDER BY tree_size DESC LIMIT 1"
        )
        now_dt = utc_now()
        issued_at = format_iso(now_dt)
        valid_until = format_iso(now_dt + timedelta(hours=self.settings.status_list_validity_hours))
        body = {
            "issued_at": issued_at,
            "valid_until": valid_until,
            "keys": [
                {
                    "key_id": k["id"],
                    "status": k["status"],
                    "valid_from": k["valid_from"],
                    "valid_until": k["valid_until"],
                    "revoked_effective_at": k["revoked_effective_at"],
                }
                for k in keys
            ],
            "revoked_documents": [d["entity_id"] for d in rev_docs],
            "tlog": {
                "tree_size": int(sth["tree_size"]) if sth else 0,
                "root_hash_hex": str(sth["root_hash_hex"]) if sth else ("0" * 64),
            },
        }
        sig = sign_single(
            self.registry,
            admin_key["algorithm"],
            admin_sk,
            b"status-list/v2",
            ctx_status_list(),
            canonical_json(body),
        )
        sl_id = new_id()
        await self.db.execute(
            "INSERT INTO key_status_lists (id, issued_at, valid_until, list_json, signature_b64u, "
            "signing_key_id, tlog_tree_size, tlog_root_hex) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                sl_id,
                issued_at,
                valid_until,
                canonical_json(body).decode("utf-8"),
                sig,
                admin_key["id"],
                body["tlog"]["tree_size"],
                body["tlog"]["root_hash_hex"],
            ),
        )
        return {
            "list": body,
            "signature_b64u": sig,
            "signing_key_id": admin_key["id"],
            "issued_at": issued_at,
            "valid_until": valid_until,
        }

    async def coverage_for_institution(self, institution_id: str) -> list[dict[str, Any]]:
        rows = await self.db.fetch_all(
            "SELECT purpose, algorithm FROM keys WHERE institution_id = ? AND status = 'active'",
            (institution_id,),
        )
        have = {(r["purpose"], r["algorithm"]) for r in rows}
        ek = self.registry.enabled_kem_names()
        es = self.registry.enabled_sig_names()
        out: list[dict[str, Any]] = []
        for pid, p in sorted(PROFILES.items()):
            enabled, _ = is_profile_enabled(pid, ek, es)
            missing: list[dict[str, str]] = []
            for alg in p.kem:
                if ("kem", alg) not in have:
                    missing.append({"purpose": "kem", "algorithm": alg})
            for alg in p.sig:
                if ("sig", alg) not in have:
                    missing.append({"purpose": "sig", "algorithm": alg})
            out.append(
                {
                    "profile": {"id": pid, "name": p.name},
                    "ready": enabled and len(missing) == 0,
                    "missing": missing,
                }
            )
        return out
