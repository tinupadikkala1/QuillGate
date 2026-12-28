# Deviations Log (`docs/DEVIATIONS.md`)

Every intentional or environmental deviation from [MASTER_SPEC_v1.1.0.md](../MASTER_SPEC_v1.1.0.md) is recorded here with its reason.

## Environment

- **Repository root**: Uses `/media/user/DATA/QuillGate/` directly instead of `pqdx/` (section 2).
- **OS**: Linux 6.11 Ubuntu (x86_64), 8 cores, ~7 GiB RAM.
- **Python**: 3.12.7 (matches spec).
- **Node.js / npm**: Node `v20.16.0`, npm `9.2.0` (spec recommends Node 22 LTS; Vite 5.4 / React 18 / TS 5.6 are fully compatible with Node 20.16).
- **OpenSSL**: 3.3.1 (`/usr/include/openssl/ssl.h` present).
- **liboqs / liboqs-python**: `0.16.0` / `0.16.0.2`. Enabled baseline: `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH_DSA_PURE_SHA2_128S`. `HQC-192` is not exposed under that literal name (`HQC-1`, `HQC-3`, `HQC-5` are present instead).

## Recorded Deviations

| Date | Area | Spec | Deviation | Reason |
|---|---|---|---|---|
| 2026-12-23 | Environment | 1.5 | Node.js `v20.16.0` instead of `22.x LTS` | System Node version installed in workspace |
| 2026-12-23 | Repo path | 2 | Root folder is `QuillGate/` instead of `pqdx/` | Existing git repository name |
| 2026-12-28 | liboqs HQC | 5.0.2 | Logical `HQC-192` falls back to `liboqs 0.16.0` mechanism `HQC-3` (`hqc@161cd4f`) | `liboqs 0.16.0` replaced Round-4 `HQC-192` naming with NIST Category 3 `HQC-3` (`is_ind_cca=True`, `pk=4514`, `sk=4602`, `ct=8978`, `ss=32`). `keys.liboqs_name` records `"HQC-3"` explicitly; `scoring.py` keeps the spec's static `9042`-byte estimate so reference tests remain untouched. |
