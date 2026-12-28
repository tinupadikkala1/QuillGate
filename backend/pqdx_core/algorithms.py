"""backend/pqdx_core/algorithms.py - algorithm registry and crypto adapters (section 5.0.2).

Strict rules:
- Pre-standard names (Kyber*, Dilithium*, SPHINCS+*) are NEVER accepted.
- A new oqs.KeyEncapsulation / oqs.Signature object is created per operation.
- Exact lengths are checked before calling encaps, decaps or verify (AD-18).
"""
from dataclasses import dataclass
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

# Ordered acceptable liboqs mechanism strings per logical name.
LIBOQS_CANDIDATES: dict[str, list[str]] = {
    "ML-KEM-512": ["ML-KEM-512"],
    "ML-KEM-768": ["ML-KEM-768"],
    "ML-KEM-1024": ["ML-KEM-1024"],
    "ML-DSA-44": ["ML-DSA-44"],
    "ML-DSA-65": ["ML-DSA-65"],
    "ML-DSA-87": ["ML-DSA-87"],
    "HQC-192": ["HQC-192", "HQC-3"],
    "SLH-DSA-SHA2-128s": ["SLH-DSA-SHA2-128s", "SLH_DSA_PURE_SHA2_128S"],
}

ALGORITHM_FAMILY: dict[str, str] = {
    "X25519": "classical",
    "ML-KEM-512": "lattice",
    "ML-KEM-768": "lattice",
    "ML-KEM-1024": "lattice",
    "HQC-192": "code",
    "ECDSA-P256": "classical",
    "ML-DSA-44": "lattice",
    "ML-DSA-65": "lattice",
    "ML-DSA-87": "lattice",
    "SLH-DSA-SHA2-128s": "hash",
}

KEM_NAMES: tuple[str, ...] = ("X25519", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "HQC-192")
SIG_NAMES: tuple[str, ...] = (
    "ECDSA-P256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
)

FORBIDDEN_PREFIXES: tuple[str, ...] = ("kyber", "dilithium", "sphincs")

EXPECTED_BASELINE_KEM = ("ML-KEM-768", 1184, 2400, 1088, 32)
EXPECTED_BASELINE_SIG = ("ML-DSA-65", 1952, 4032, 3309)


class CryptoInputError(ValueError):
    """Raised when key, ciphertext or signature length/encoding fails pre-flight checks."""


class AlgorithmUnavailableError(LookupError):
    """Raised when a requested algorithm is not enabled in this build."""


class KemAlgorithm(Protocol):
    name: str
    family: str
    liboqs_name: str | None
    public_key_len: int
    secret_key_len: int
    ciphertext_len: int
    shared_secret_len: int

    def keygen(self) -> tuple[bytes, bytes]: ...
    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]: ...
    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes: ...


class SigAlgorithm(Protocol):
    name: str
    family: str
    liboqs_name: str | None
    public_key_len: int
    secret_key_len: int
    signature_len: int | None
    max_signature_len: int

    def keygen(self) -> tuple[bytes, bytes]: ...
    def sign(self, secret_key: bytes, message: bytes) -> bytes: ...
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


def _reject_prestandard(name: str) -> None:
    lower = name.lower()
    if any(lower.startswith(prefix) for prefix in FORBIDDEN_PREFIXES):
        raise AlgorithmUnavailableError(f"pre-standard algorithm name forbidden: {name}")


class X25519Adapter:
    """Classical X25519 KEM adapter using cryptography."""

    name = "X25519"
    family = "classical"
    liboqs_name: str | None = None
    public_key_len = 32
    secret_key_len = 32
    ciphertext_len = 32
    shared_secret_len = 32

    def keygen(self) -> tuple[bytes, bytes]:
        sk = x25519.X25519PrivateKey.generate()
        pk_bytes = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        sk_bytes = sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return pk_bytes, sk_bytes

    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]:
        if len(public_key) != self.public_key_len:
            raise CryptoInputError("X25519 public key must be 32 bytes")
        eph = x25519.X25519PrivateKey.generate()
        peer_pk = x25519.X25519PublicKey.from_public_bytes(public_key)
        ss = eph.exchange(peer_pk)
        if ss == bytes(32):
            raise CryptoInputError("X25519 derived all-zero shared secret")
        ct = eph.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return ct, ss

    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(secret_key) != self.secret_key_len or len(ciphertext) != self.ciphertext_len:
            raise CryptoInputError("X25519 secret key and ciphertext must be 32 bytes")
        sk = x25519.X25519PrivateKey.from_private_bytes(secret_key)
        eph_pk = x25519.X25519PublicKey.from_public_bytes(ciphertext)
        ss = sk.exchange(eph_pk)
        if ss == bytes(32):
            raise CryptoInputError("X25519 derived all-zero shared secret")
        return ss


class EcdsaP256Adapter:
    """Classical ECDSA-P256 (SHA-256, DER) signature adapter using cryptography."""

    name = "ECDSA-P256"
    family = "classical"
    liboqs_name: str | None = None
    public_key_len = 65  # X9.62 uncompressed point
    secret_key_len = 32  # big-endian scalar
    signature_len: int | None = None
    max_signature_len = 72

    def keygen(self) -> tuple[bytes, bytes]:
        sk = ec.generate_private_key(ec.SECP256R1())
        pk_bytes = sk.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        sk_bytes = sk.private_numbers().private_value.to_bytes(32, "big")
        return pk_bytes, sk_bytes

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        if len(secret_key) != self.secret_key_len:
            raise CryptoInputError("ECDSA-P256 secret key must be 32 bytes")
        scalar = int.from_bytes(secret_key, "big")
        sk = ec.derive_private_key(scalar, ec.SECP256R1())
        return sk.sign(message, ec.ECDSA(hashes.SHA256()))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != self.public_key_len or public_key[0] != 0x04:
            return False
        if not (8 <= len(signature) <= self.max_signature_len):
            return False
        try:
            decode_dss_signature(signature)
            pk = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_key)
            pk.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except (ValueError, InvalidSignature):
            return False


class LiboqsKemAdapter:
    """Per-call liboqs KEM adapter with strict length checks."""

    def __init__(self, name: str, liboqs_name: str, details: dict[str, int]) -> None:
        self.name = name
        self.family = ALGORITHM_FAMILY[name]
        self.liboqs_name: str | None = liboqs_name
        self.public_key_len = int(details["length_public_key"])
        self.secret_key_len = int(details["length_secret_key"])
        self.ciphertext_len = int(details["length_ciphertext"])
        self.shared_secret_len = int(details["length_shared_secret"])

    def keygen(self) -> tuple[bytes, bytes]:
        import oqs

        with oqs.KeyEncapsulation(self.liboqs_name) as kem:
            pk = bytes(kem.generate_keypair())
            sk = bytes(kem.export_secret_key())
        return pk, sk

    def encaps(self, public_key: bytes) -> tuple[bytes, bytes]:
        if len(public_key) != self.public_key_len:
            raise CryptoInputError(
                f"{self.name} public key length {len(public_key)} != {self.public_key_len}"
            )
        import oqs

        with oqs.KeyEncapsulation(self.liboqs_name) as kem:
            ct, ss = kem.encap_secret(public_key)
        return bytes(ct), bytes(ss)

    def decaps(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        if len(secret_key) != self.secret_key_len:
            raise CryptoInputError(
                f"{self.name} secret key length {len(secret_key)} != {self.secret_key_len}"
            )
        if len(ciphertext) != self.ciphertext_len:
            raise CryptoInputError(
                f"{self.name} ciphertext length {len(ciphertext)} != {self.ciphertext_len}"
            )
        import oqs

        with oqs.KeyEncapsulation(self.liboqs_name, secret_key=secret_key) as kem:
            ss = kem.decap_secret(ciphertext)
        return bytes(ss)


class LiboqsSigAdapter:
    """Per-call liboqs Signature adapter with strict length checks (AD-18)."""

    def __init__(self, name: str, liboqs_name: str, details: dict[str, int]) -> None:
        self.name = name
        self.family = ALGORITHM_FAMILY[name]
        self.liboqs_name: str | None = liboqs_name
        self.public_key_len = int(details["length_public_key"])
        self.secret_key_len = int(details["length_secret_key"])
        sig_len = int(details["length_signature"])
        self.signature_len: int | None = sig_len
        self.max_signature_len = sig_len

    def keygen(self) -> tuple[bytes, bytes]:
        import oqs

        with oqs.Signature(self.liboqs_name) as sig:
            pk = bytes(sig.generate_keypair())
            sk = bytes(sig.export_secret_key())
        return pk, sk

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        if len(secret_key) != self.secret_key_len:
            raise CryptoInputError(
                f"{self.name} secret key length {len(secret_key)} != {self.secret_key_len}"
            )
        import oqs

        with oqs.Signature(self.liboqs_name, secret_key=secret_key) as sig:
            return bytes(sig.sign(message))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if len(public_key) != self.public_key_len:
            return False
        if self.signature_len is not None and len(signature) != self.signature_len:
            return False
        import oqs

        try:
            with oqs.Signature(self.liboqs_name) as sig:
                return bool(sig.verify(message, signature, public_key))
        except Exception:
            return False


@dataclass
class AlgorithmRegistry:
    """Startup-built registry of available KEM and signature adapters."""

    kems: dict[str, KemAlgorithm]
    sigs: dict[str, SigAlgorithm]
    liboqs_version: str | None = None
    liboqs_python_version: str | None = None

    def get_kem(self, name: str) -> KemAlgorithm:
        _reject_prestandard(name)
        if name not in self.kems:
            raise AlgorithmUnavailableError(f"KEM algorithm unavailable: {name}")
        return self.kems[name]

    def get_sig(self, name: str) -> SigAlgorithm:
        _reject_prestandard(name)
        if name not in self.sigs:
            raise AlgorithmUnavailableError(f"Signature algorithm unavailable: {name}")
        return self.sigs[name]

    def enabled_kem_names(self) -> list[str]:
        return sorted(self.kems.keys())

    def enabled_sig_names(self) -> list[str]:
        return sorted(self.sigs.keys())


def build_registry(*, require_liboqs: bool = True, verify_baselines: bool = True) -> AlgorithmRegistry:
    """Detect available algorithms from liboqs and build the registry."""
    kems: dict[str, KemAlgorithm] = {"X25519": X25519Adapter()}
    sigs: dict[str, SigAlgorithm] = {"ECDSA-P256": EcdsaP256Adapter()}
    oqs_ver: str | None = None
    oqs_py_ver: str | None = None

    if require_liboqs:
        try:
            import oqs

            oqs_ver = str(oqs.oqs_version())
            oqs_py_ver = str(oqs.oqs_python_version())
            enabled_kems = set(oqs.get_enabled_kem_mechanisms())
            enabled_sigs = set(oqs.get_enabled_sig_mechanisms())

            for logical, candidates in LIBOQS_CANDIDATES.items():
                if logical in KEM_NAMES:
                    for cand in candidates:
                        if cand in enabled_kems:
                            with oqs.KeyEncapsulation(cand) as k:
                                details = dict(k.details)
                            kems[logical] = LiboqsKemAdapter(logical, cand, details)
                            break
                elif logical in SIG_NAMES:
                    for cand in candidates:
                        if cand in enabled_sigs:
                            with oqs.Signature(cand) as s:
                                details = dict(s.details)
                            sigs[logical] = LiboqsSigAdapter(logical, cand, details)
                            break
        except ImportError as exc:
            raise RuntimeError("liboqs-python is required but not installed") from exc

    if verify_baselines and require_liboqs:
        k_name, k_pk, k_sk, k_ct, k_ss = EXPECTED_BASELINE_KEM
        if k_name not in kems:
            raise RuntimeError(f"baseline algorithm {k_name} missing from liboqs build")
        km = kems[k_name]
        if (km.public_key_len, km.secret_key_len, km.ciphertext_len, km.shared_secret_len) != (
            k_pk,
            k_sk,
            k_ct,
            k_ss,
        ):
            raise RuntimeError(f"{k_name} length self-test failed")

        s_name, s_pk, s_sk, s_sig = EXPECTED_BASELINE_SIG
        if s_name not in sigs:
            raise RuntimeError(f"baseline algorithm {s_name} missing from liboqs build")
        sm = sigs[s_name]
        if (sm.public_key_len, sm.secret_key_len, sm.signature_len) != (s_pk, s_sk, s_sig):
            raise RuntimeError(f"{s_name} length self-test failed")

    return AlgorithmRegistry(
        kems=kems,
        sigs=sigs,
        liboqs_version=oqs_ver,
        liboqs_python_version=oqs_py_ver,
    )
