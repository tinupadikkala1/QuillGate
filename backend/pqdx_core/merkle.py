"""backend/pqdx_core/merkle.py - RFC 6962-style Merkle tree (left-balanced) with SHA3-256 and 0x00/0x01 domain prefixes.
Shared by batch signing (Feature 5), selective redaction (Feature 6) and key transparency (Feature 7)."""
import hashlib
from typing import List

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def _h(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def leaf_hash(entry: bytes) -> bytes:
    return _h(LEAF_PREFIX + entry)


def node_hash(left: bytes, right: bytes) -> bytes:
    return _h(NODE_PREFIX + left + right)


EMPTY_ROOT = _h(b"")


def _split(n: int) -> int:
    """Largest power of two strictly smaller than n (n >= 2)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def root_from_leaf_hashes(lh: List[bytes]) -> bytes:
    n = len(lh)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return lh[0]
    k = _split(n)
    return node_hash(root_from_leaf_hashes(lh[:k]), root_from_leaf_hashes(lh[k:]))


def audit_path(index: int, lh: List[bytes]) -> List[bytes]:
    """Inclusion proof for leaf `index` in the tree over leaf hashes `lh` (RFC 6962 section 2.1.1)."""
    n = len(lh)
    if not 0 <= index < n:
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return audit_path(index, lh[:k]) + [root_from_leaf_hashes(lh[k:])]
    return audit_path(index - k, lh[k:]) + [root_from_leaf_hashes(lh[:k])]


def verify_inclusion(leaf: bytes, index: int, tree_size: int, path: List[bytes], root: bytes) -> bool:
    """`leaf` is the already-prefixed leaf hash. RFC 9162 section 2.1.3.2."""
    if tree_size <= 0 or not 0 <= index < tree_size:
        return False
    fn, sn, r = index, tree_size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = node_hash(p, r)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _subproof(m: int, lh: List[bytes], complete: bool) -> List[bytes]:
    n = len(lh)
    if m == n:
        return [] if complete else [root_from_leaf_hashes(lh)]
    k = _split(n)
    if m <= k:
        return _subproof(m, lh[:k], complete) + [root_from_leaf_hashes(lh[k:])]
    return _subproof(m - k, lh[k:], False) + [root_from_leaf_hashes(lh[:k])]


def consistency_proof(first: int, lh: List[bytes]) -> List[bytes]:
    """Proof that the tree of the first `first` leaves is a prefix of the tree over all of `lh` (RFC 6962 section 2.1.2)."""
    n = len(lh)
    if not 0 < first <= n:
        raise ValueError("first must satisfy 0 < first <= tree size")
    return _subproof(first, lh, True)


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes, proof: List[bytes]) -> bool:
    """RFC 9162 section 2.1.4.2. A first tree of size 0 is not accepted here; callers skip the check on first contact."""
    if first <= 0 or first > second:
        return False
    if first == second:
        return proof == [] and first_root == second_root
    if not proof:
        return False
    path = list(proof)
    if first & (first - 1) == 0:  # first is a power of two
        path.insert(0, first_root)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root
