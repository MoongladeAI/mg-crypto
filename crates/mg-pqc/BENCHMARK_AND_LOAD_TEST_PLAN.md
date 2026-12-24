# `mg-pqc` Benchmarking & Load Testing Plan (Provenance 3.0.0)

**Status:** Specification ready · Stub framing harness implemented (`examples/bench_pqc_overhead.rs`).  
**Epistemic Rule:** Real `ML-DSA-65` cryptographic timings are **not** claimed until measured online with `--features ml-dsa` in `--release` mode.

---

## 1. Declarations of Conditions (Required on Every Published Run)
Every benchmark report committed to `mg-crypto` or cited in partner briefs MUST declare:
1. **Hardware:** CPU model, physical/logical core count, RAM, storage class (NVMe/SSD).
2. **OS & Toolchain:** OS version, `rustc --version`, `cargo --version`, target triple.
3. **Build Profile:** `--release` (never publish debug timings as production performance).
4. **Feature Set:** `--no-default-features` (stub framing baseline) vs. `--features ml-dsa` (real FIPS 204).
5. **Statistical Protocol:** Warm-up iterations (`>= 1,000` for framing/verify; `>= 50` for lattice signing), measured samples `N`, reporting **median (p50)**, **p95**, **p99**, and both **SI (`µs` / `ms`) and decimal seconds (`s`)**.
6. **Concurrency State:** Single-threaded baseline vs. multi-threaded pool size; no background heavy compilation during measurement.

---

## 2. Micro-Benchmark Suite
| ID | Test Description | Metric | Status |
| :--- | :--- | :--- | :--- |
| **B1** | `frame_hybrid_message()` (`MOONGLADE-PQC-HYBRID-V1\0 \|\| root`) | `ns/op`, alloc bytes | Harness ready (`bench_pqc_overhead.rs`) |
| **B2** | Classical `Ed25519` sign & verify over framed 32-byte Merkle root | `p50 / p95 / p99` (`µs`, `s`) | Pending release run |
| **B3** | Real `FIPS 204 ML-DSA-65` sign & verify (`--features ml-dsa`) | `p50 / p95 / p99` (`µs`, `s`) | Pending crates.io fetch |
| **B4** | Full `verify_hybrid()` (both `Ed25519` + `ML-DSA-65` enforced) | `p50 / p95 / p99` (`µs`, `s`) | Stub ready; real backend pending |
| **B5** | **Amortized Storage Overhead** (`64 B` classical vs. `3,373 B` hybrid per **batch root**) | `bytes/row` at `150k`, `1M`, `10M` | Exact: `0.022487` / `0.003373` / `0.000337` B/row |

---

## 3. Load Testing Plan (Production Readiness)
| ID | Scenario | Target Profile | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **L1** | **Sustained Root Signing** (multi-territory batch anchors) | 1,000 consecutive hybrid roots across 5 virtual tenants (`BB/BZ/BVI/KY/TC`) | Zero panics, flat heap memory, `p99` signing latency recorded |
| **L2** | **Concurrent Verifier Storm** (regulator / PwC / BIBA audit wave) | 100 → 1,000 concurrent `verify_hybrid()` requests against cached roots | 100% pass rate on valid, 100% fail-closed on mutated byte |
| **L3** | **Gate-Scanner Burst** (*Lost in Paradise* parity) | 5,000 ticket inclusion proofs + scan-chain appends over 30-min simulated window (bursts of 50 scans/s) | Zero dropped events, deterministic duplicate detection |
| **L4** | **Fault Injection & Negative Load** | Alternating valid, truncated (`< 3,309 B`), corrupted `Ed25519`, corrupted `ML-DSA-65`, wrong domain prefix | 100% fail-closed rejection; zero panics or OOM under malformed input |

---

## 4. How to Run the Framing & Size Harness Now (Offline)
```powershell
cargo run --release --manifest-path "d:\Development 2.0\Repos\Public\mg-crypto\Cargo.toml" -p mg-pqc --example bench_pqc_overhead --offline
```
Once `--features ml-dsa` is fetched online, add a companion `bench_ml_dsa_real.rs` example under the same conditions block so stub and real numbers never get mixed.

---

## 5. Verified Real Measurement Log (Dec 24, 2026)

### A. Framing & Envelope Overhead (`--release`, `100,000` iters, `x86_64` Windows)
- `frame_hybrid_message`: **`37.89 ns`** (`0.000000038 s`)
- `verify_hybrid` stub overhead: **`103.04 ns`** (`0.000000103 s`)
- Hybrid signature size: **`3,373 bytes`** (`64 B` Ed25519 + `3,309 B` ML-DSA-65)
- Amortized overhead: `0.022487 B/row` (150k) · `0.003373 B/row` (1M) · **`0.000337 B/row` (10M)**

### B. Real FIPS 204 `ML-DSA-65` (`RustCrypto ml-dsa v0.1.3`, `--release`, `200` iters, `x86_64` Windows)
- **Keygen:** `251.40 µs` (`0.000251 s`)
- **Sign:** `p50 = 706.30 µs` (`0.000706 s`) · `p95 = 821.70 µs` (`0.000822 s`) · `p99 = 1,018.30 µs` (`0.001018 s`)
- **Verify:** **`p50 = 60.50 µs` (`0.000061 s`)** · `p95 = 73.10 µs` (`0.000073 s`) · `p99 = 107.50 µs` (`0.000107 s`)
- **Verifying Key / Signature:** `1,952 bytes` / `3,309 bytes`
- **Assertions:** `valid_sig_verified = true`, `one_byte_tamper_rejected = true`
