# QuillGate (PQDX v1.1.0) — Benchmark Report

## Methodology
The built-in benchmark runner (**C11**, `POST /api/v1/benchmarks/run`, UI at `/advanced/benchmarks`) measures in-process primitive operations with configurable warmup and iteration counts:
- `kem_encaps` (ms)
- `kem_decaps` (ms)
- `sign` (ms)
- `verify` (ms)
- `crypto_overhead_bytes` (bytes — KEM ciphertext + signature size)

Summary statistics (`min`, `median`, `mean`, `p95`, `max`, `stdev`) are stored in `benchmark_runs` and `benchmark_results` alongside Python version, CPU count, OS platform, and `liboqs` version.

## Environment Notes
- Reference dev machine: Linux, Python `3.12.7`, OpenSSL `3.3.1`, 8 CPU cores, ~6.9 GiB RAM, `liboqs 0.16.0` (with `liboqs-python 0.16.0.2`).
- In offline classical-fallback test mode (`require_liboqs=False`), only Profile 1 (`CLASSICAL`: `X25519` + `ECDSA-P256`) is benchmarked.
- When running with `liboqs 0.16.0` enabled, all available lattice and hybrid profiles are included automatically; `HQC-192` profiles remain disabled fail-closed as documented in `docs/DEVIATIONS.md`.

## Reproducing Results
1. Start the backend and sign in as an admin or auditor.
2. Navigate to **Benchmarks (`/advanced/benchmarks`)**.
3. Choose iteration count (`3`, `5`, `10`, or `20`) and click **Run benchmark**.
4. Inspect the Recharts median latency chart and detailed percentile table.
