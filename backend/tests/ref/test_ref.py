import hashlib, os, random, struct
import pytest
from cryptography.exceptions import InvalidTag
from pqdx_core.canonical import canonical_json, build_signed_message, b64u_encode, b64u_decode, hex_decode, lp
from pqdx_core.merkle import (leaf_hash, root_from_leaf_hashes, audit_path, verify_inclusion, consistency_proof,
                        verify_consistency, EMPTY_ROOT)
from pqdx_core.envelope_core import (derive_kek, wrap_dek, unwrap_dek, split_plaintext, encrypt_chunks, decrypt_chunks)


def test_canonical_json():
    assert canonical_json({"b": 1, "a": [1, {"d": "é", "c": None}]}) == '{"a":[1,{"c":null,"d":"é"}],"b":1}'.encode()
    with pytest.raises(ValueError):
        canonical_json({"x": 1.5})
    with pytest.raises(ValueError):
        canonical_json({"x": [float("nan")]})


def test_b64u_roundtrip():
    for n in range(0, 40):
        d = os.urandom(n)
        assert b64u_decode(b64u_encode(d)) == d


@pytest.mark.parametrize("bad", ["AAAAAA=", "AA\nAAA", "AAAA AAAA", "AA*AAA", "A", "AAAAA", "AAAAAB", "AA+/", "AA==", "é"])
def test_b64u_decode_rejects_non_canonical_forms(bad):
    with pytest.raises(ValueError):
        b64u_decode(bad)


def test_b64u_decode_accepts_canonical_three_byte_group():
    assert b64u_decode("AAAB") == b"\x00\x00\x01"


def test_b64u_decode_rejects_trailing_bit_malleability():
    # "AA" decodes to one zero byte; "AB" has a non-zero unused trailing bit and must NOT decode to the same byte.
    assert b64u_decode("AA") == b"\x00"
    with pytest.raises(ValueError):
        b64u_decode("AB")


def test_hex_decode_is_strict():
    assert hex_decode("00ff") == b"\x00\xff"
    assert hex_decode("") == b""
    assert hex_decode("ab" * 32, 32) == bytes.fromhex("ab" * 32)
    for bad in ["00FF", "0g", "abc", "ab cd", "0xab", "ab\n", " ab"]:
        with pytest.raises(ValueError):
            hex_decode(bad)
    with pytest.raises(ValueError):
        hex_decode("ab" * 31, 32)


def test_signed_message_is_domain_separated():
    m = b"manifest"
    a = build_signed_message(b"manifest/v2", b"ctx1", m)
    assert a != build_signed_message(b"cosign/v2", b"ctx1", m)
    assert a != build_signed_message(b"manifest/v2", b"ctx2", m)
    assert a != build_signed_message(b"manifest/v2", b"ctx1", m + b"x")


@pytest.mark.parametrize("n", list(range(1, 41)))
def test_inclusion_all_leaves(n):
    lh = [leaf_hash(b"e%d" % i) for i in range(n)]
    root = root_from_leaf_hashes(lh)
    for i in range(n):
        p = audit_path(i, lh)
        assert verify_inclusion(lh[i], i, n, p, root)
        # negative: wrong index / wrong leaf / wrong size / tampered path
        if n > 1:
            assert not verify_inclusion(lh[i], (i + 1) % n, n, p, root) or (i + 1) % n == i
        assert not verify_inclusion(leaf_hash(b"x"), i, n, p, root)
        if p:
            bad = list(p); bad[0] = bytes(32)
            assert not verify_inclusion(lh[i], i, n, bad, root)
            assert not verify_inclusion(lh[i], i, n, p[:-1], root)


def test_inclusion_proof_length_log():
    n = 1000
    lh = [leaf_hash(b"e%d" % i) for i in range(n)]
    assert max(len(audit_path(i, lh)) for i in range(0, n, 37)) <= 10


@pytest.mark.parametrize("n", list(range(1, 41)))
def test_consistency_all_pairs(n):
    lh = [leaf_hash(b"e%d" % i) for i in range(n)]
    second_root = root_from_leaf_hashes(lh)
    for m in range(1, n + 1):
        first_root = root_from_leaf_hashes(lh[:m])
        proof = consistency_proof(m, lh)
        assert verify_consistency(m, n, first_root, second_root, proof)
        if m < n:
            assert not verify_consistency(m, n, bytes(32), second_root, proof)
            assert not verify_consistency(m, n, first_root, bytes(32), proof)
            bad = list(proof); bad[-1] = bytes(32)
            assert not verify_consistency(m, n, first_root, second_root, bad)
            assert not verify_consistency(m, n, first_root, second_root, proof + [bytes(32)])


def test_rewrite_history_detected():
    lh = [leaf_hash(b"e%d" % i) for i in range(12)]
    old_root = root_from_leaf_hashes(lh[:7])
    forged = list(lh); forged[2] = leaf_hash(b"evil")
    new_root = root_from_leaf_hashes(forged)
    proof = consistency_proof(7, forged)
    assert not verify_consistency(7, 12, old_root, new_root, proof)


def test_empty_root():
    assert root_from_leaf_hashes([]) == EMPTY_ROOT == hashlib.sha3_256(b"").digest()


def test_kek_wrap_roundtrip_and_binding():
    ss = [os.urandom(32), os.urandom(32)]; cts = [os.urandom(32), os.urandom(1088)]; pks = [os.urandom(32), os.urandom(1184)]
    kek = derive_kek(ss, "HYBRID", "doc1", "A", "B", "keyB", cts, pks)
    assert len(kek) == 32
    assert kek != derive_kek(ss, "LATTICE", "doc1", "A", "B", "keyB", cts, pks)
    assert kek != derive_kek(ss, "HYBRID", "doc2", "A", "B", "keyB", cts, pks)
    assert kek != derive_kek(ss, "HYBRID", "doc1", "A", "B", "keyB", [cts[0], os.urandom(1088)], pks)
    dek, nonce = os.urandom(32), os.urandom(12)
    w = wrap_dek(kek, dek, "doc1", "B", nonce)
    assert len(w) == 48 and unwrap_dek(kek, w, "doc1", "B", nonce) == dek
    with pytest.raises(InvalidTag):
        unwrap_dek(kek, w, "doc1", "C", nonce)


@pytest.mark.parametrize("size", [0, 1, 255, 256, 257, 1000, 4096])
def test_chunk_roundtrip(size):
    dek, pre, mh = os.urandom(32), os.urandom(4), hashlib.sha256(b"m").digest()
    data = os.urandom(size)
    chunks = split_plaintext(data, 256)
    payload = b"".join(encrypt_chunks(dek, pre, "doc", mh, chunks))
    out = b"".join(decrypt_chunks(dek, pre, "doc", mh, payload, len(chunks)))
    assert out == data


def _records(payload):
    off, recs = 0, []
    while off < len(payload):
        (n,) = struct.unpack(">I", payload[off:off + 4]); recs.append(payload[off:off + 4 + n]); off += 4 + n
    return recs


def test_chunk_attacks_rejected():
    dek, pre, mh = os.urandom(32), os.urandom(4), hashlib.sha256(b"m").digest()
    chunks = split_plaintext(os.urandom(256 * 5), 256)
    recs = _records(b"".join(encrypt_chunks(dek, pre, "doc", mh, chunks)))
    assert len(recs) == 5

    def run(rs, count=5, doc="doc", mhash=mh):
        return b"".join(decrypt_chunks(dek, pre, doc, mhash, b"".join(rs), count))
    run(recs)
    with pytest.raises(InvalidTag):            # reorder
        run([recs[1], recs[0]] + recs[2:])
    with pytest.raises(InvalidTag):            # duplicate
        run(recs[:2] + [recs[1]] + recs[2:], 6)
    with pytest.raises(InvalidTag):            # remove middle
        run(recs[:2] + recs[3:], 4)
    with pytest.raises(InvalidTag):            # truncate at a chunk boundary (drop last)
        run(recs[:-1], 4)
    with pytest.raises((ValueError, InvalidTag)):  # truncate inside a record
        run(recs[:-1] + [recs[-1][:-3]])
    with pytest.raises(InvalidTag):            # append extra record
        run(recs + [recs[0]], 6)
    bad = bytearray(recs[2]); bad[10] ^= 1
    with pytest.raises(InvalidTag):            # bit flip
        run(recs[:2] + [bytes(bad)] + recs[3:])
    with pytest.raises(InvalidTag):            # other document id
        run(recs, doc="other")
    with pytest.raises(InvalidTag):            # other manifest hash
        run(recs, mhash=hashlib.sha256(b"x").digest())
    with pytest.raises(ValueError):            # wrong expected chunk count
        run(recs, count=4)
    with pytest.raises(ValueError):            # empty payload
        run([], 1)


# ---------------- key files ----------------
from pqdx_core.keyfile import encrypt_keyfile, decrypt_keyfile, InvalidPassphrase, KeyfileError


def test_keyfile_roundtrip_and_failures():
    sk = os.urandom(4032)
    kf = encrypt_keyfile(sk, "correct horse battery", "k1", "ML-DSA-65", "sig", time_cost=1, memory_kib=8192)
    assert decrypt_keyfile(kf, "correct horse battery") == sk
    with pytest.raises(InvalidPassphrase):
        decrypt_keyfile(kf, "wrong passphrase!!")
    for field, value in (("key_id", "k2"), ("algorithm", "ML-DSA-87"), ("purpose", "kem")):
        bad = dict(kf); bad[field] = value
        with pytest.raises(InvalidPassphrase):
            decrypt_keyfile(bad, "correct horse battery")
    bad = dict(kf); bad["kdf"] = dict(kf["kdf"], memory_kib=10 ** 7)
    with pytest.raises(KeyfileError):
        decrypt_keyfile(bad, "correct horse battery")
    with pytest.raises(KeyfileError):
        decrypt_keyfile({"format": "x"}, "correct horse battery")
    with pytest.raises(ValueError):
        encrypt_keyfile(sk, "short", "k1", "ML-DSA-65", "sig")
