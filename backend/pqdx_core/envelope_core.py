"""backend/pqdx_core/envelope_core.py - KEK derivation, DEK wrapping and the chunked AES-256-GCM payload format (package format v2)."""
import struct
from typing import Iterable, Iterator, List, Sequence, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canonical import lp, sha256, u64

HKDF_SALT_PREFIX = b"PQDX2/hkdf-salt/"


def derive_kek(shared_secrets: Sequence[bytes], profile_name: str, doc_id: str, sender_id: str, recipient_id: str,
               recipient_key_id: str, kem_ciphertexts: Sequence[bytes], recipient_kem_public_keys: Sequence[bytes]) -> bytes:
    """Transcript-bound combiner. `shared_secrets`, `kem_ciphertexts`, `recipient_kem_public_keys` are in the profile's fixed component order."""
    ikm = b"".join(shared_secrets)
    salt = sha256(HKDF_SALT_PREFIX + profile_name.encode())
    info = (lp(b"PQDX2/kek") + lp(profile_name.encode()) + lp(doc_id.encode()) + lp(sender_id.encode()) +
            lp(recipient_id.encode()) + lp(recipient_key_id.encode()) +
            lp(b"".join(lp(c) for c in kem_ciphertexts)) + lp(b"".join(lp(k) for k in recipient_kem_public_keys)))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def _wrap_aad(doc_id: str, recipient_id: str) -> bytes:
    return lp(b"PQDX2/wrap") + lp(doc_id.encode()) + lp(recipient_id.encode())


def wrap_dek(kek: bytes, dek: bytes, doc_id: str, recipient_id: str, nonce: bytes) -> bytes:
    """Returns 48 bytes (32-byte DEK + 16-byte tag). `nonce` is 12 random bytes supplied by the caller and stored next to the wrap."""
    if len(dek) != 32 or len(nonce) != 12:
        raise ValueError("DEK must be 32 bytes and nonce 12 bytes")
    return AESGCM(kek).encrypt(nonce, dek, _wrap_aad(doc_id, recipient_id))


def unwrap_dek(kek: bytes, wrapped: bytes, doc_id: str, recipient_id: str, nonce: bytes) -> bytes:
    return AESGCM(kek).decrypt(nonce, wrapped, _wrap_aad(doc_id, recipient_id))


def _chunk_aad(doc_id: str, manifest_hash: bytes, index: int, is_last: bool) -> bytes:
    return lp(b"PQDX2/chunk") + lp(doc_id.encode()) + lp(manifest_hash) + u64(index) + (b"\x01" if is_last else b"\x00")


def _chunk_nonce(nonce_prefix: bytes, index: int) -> bytes:
    if len(nonce_prefix) != 4:
        raise ValueError("nonce prefix must be 4 bytes")
    return nonce_prefix + u64(index)


def split_plaintext(data: bytes, chunk_size: int) -> List[bytes]:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if not data:
        return [b""]
    return [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)]


def encrypt_chunks(dek: bytes, nonce_prefix: bytes, doc_id: str, manifest_hash: bytes, chunks: Iterable[bytes]) -> Iterator[bytes]:
    """Yields payload records `u32(len(ct)) || ct`. Uses one-chunk lookahead so the last chunk is flagged. `chunks` must yield at least one item."""
    aes = AESGCM(dek)
    it = iter(chunks)
    try:
        current = next(it)
    except StopIteration:
        raise ValueError("at least one chunk (possibly empty) is required")
    index = 0
    while True:
        try:
            nxt = next(it)
            is_last = False
        except StopIteration:
            nxt, is_last = None, True
        ct = aes.encrypt(_chunk_nonce(nonce_prefix, index), current, _chunk_aad(doc_id, manifest_hash, index, is_last))
        yield struct.pack(">I", len(ct)) + ct
        if is_last:
            return
        current, index = nxt, index + 1


def iter_records(payload: bytes) -> Iterator[Tuple[bytes, bool]]:
    """Yields (ciphertext, is_last). Raises ValueError on a malformed or truncated record."""
    off, total = 0, len(payload)
    if total == 0:
        raise ValueError("empty payload")
    while off < total:
        if off + 4 > total:
            raise ValueError("truncated record header")
        (n,) = struct.unpack(">I", payload[off:off + 4])
        if n < 16 or off + 4 + n > total:
            raise ValueError("truncated or invalid record")
        ct = payload[off + 4:off + 4 + n]
        off += 4 + n
        yield ct, off == total


def decrypt_chunks(dek: bytes, nonce_prefix: bytes, doc_id: str, manifest_hash: bytes, payload: bytes,
                   expected_chunk_count: int) -> Iterator[bytes]:
    """Yields plaintext chunks. Raises InvalidTag (tampering, reorder, duplicate, truncation) or ValueError (structure, wrong chunk count)."""
    aes = AESGCM(dek)
    count = 0
    for index, (ct, is_last) in enumerate(iter_records(payload)):
        yield aes.decrypt(_chunk_nonce(nonce_prefix, index), ct, _chunk_aad(doc_id, manifest_hash, index, is_last))
        count = index + 1
    if count != expected_chunk_count:
        raise ValueError(f"chunk count {count} != expected {expected_chunk_count}")
