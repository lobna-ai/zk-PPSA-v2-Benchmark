# EB-SSE Benchmark (Epoch-Bounded Searchable Encryption)

Reproducible benchmark that accompanies the paper *Epoch-Bounded Searchable Encryption for Longitudinal Psychiatric Health Records on Hyperledger Fabric and IPFS*.

A single script regenerates **Table 2** (prototype run) and **Table 3** (multi-scale comparison). Every number in the output is measured; nothing is hard-coded.

## Requirements

- Node.js 18 or newer (no npm dependencies; uses only `crypto`, `fs`, `os`)

## Run

```bash
node eb_sse_benchmark.js
```

Defaults match the paper: 12 epochs, scales 500 / 1,000 / 2,500 / 5,000 records, 5 runs per scale, 500 queries per run, prototype of 60 records over 6 epochs.

| Flag | Default | Meaning |
|---|---|---|
| `--scales` | `500,1000,2500,5000` | record counts for Table 3 |
| `--epochs` | `12` | epochs for Table 3 |
| `--runs` | `5` | independent runs per scale |
| `--queries` | `500` | timed queries per run |
| `--seed` | `1337` | dataset/query/key seed (run *i* uses `seed + i`) |
| `--tagHex` | `16` | hex chars kept from the HMAC tag (16 = 64 bits) |
| `--out` | `eb_sse_results.json` | results file (JSON is also printed to stdout) |

A short human-readable summary is printed to stderr. Runtime is about one minute on a laptop-class CPU.

## Output map

| Paper item | JSON path |
|---|---|
| Table 2 | `prototype` |
| Table 3, one row per scale | `scales[]` |
| Byte-footprint sensitivity to payload size | `payloadSensitivity` |
| Machine, Node version, parameters, methodology | `environment`, `parameters`, `methodology` |

## What is measured

- **Setup (EB-SSE):** AES-256-GCM encryption, epoch-tag generation and metadata construction for the whole batch. Epoch keys are derived once per epoch.
- **Query latency:** per-query wall time (`process.hrtime`), including the trapdoor HMAC and the lookup. 200 warm-up queries are discarded and the method order is rotated per run. Reported as mean ± sample SD (n-1) across runs.
- **Baselines:** `unindexed` (linear scan over plaintext), `staticSSE` (one key for all epochs, post-filtered by epoch), `counterFPSSE` (simplified counter-based baseline: labels `HMAC(K, kw|counter)`, search walks all counters). `counterFPSSE` is a simplified model of the cost described in the paper, not an implementation of Sophos or another specific scheme.
- **Bytes:** `metadataVsOffChainReductionPct = (iv + ciphertext + authTag − on-ledger metadata) / (iv + ciphertext + authTag)`. This depends on the note length (the synthetic notes are 200–1999 bytes). `payloadSensitivity` shows how it changes; for very short payloads the metadata is larger than the payload.
- **Correctness:** every indexed method must return exactly the plaintext ground-truth result set for every query (`mismatchesVsPlaintextGroundTruth` must be 0).
- **Crypto checks:** round-trip decryption, rejection of decryption with another epoch's key, and rejection when the AAD (patient pseudonym, epoch, record id) is altered.

## Isolation audit

Trapdoors built for epoch *a* are replayed against all other epochs, once against a **tag-only index** (no epoch namespace in the key) and once against composite `epoch:tag` keys, so isolation can only come from the key derivation, not from string prefixes. Keywords are drawn independently of the epoch, so they recur across epochs, as in real longitudinal care.

Static SSE is audited the same way as a **positive control**: on this workload it must produce cross-epoch matches. `crossEpochMatches = 0` for EB-SSE is meaningful only because the control is greater than 0. Audit and crypto counters are summed over the runs of a scale.

## Cryptographic construction

- `K_ek = HMAC-SHA256(K_master, "eb-sse:v3:epoch:<e>")`
- Independent subkeys per epoch: `K_enc = HMAC(K_ek, "…:enc")`, `K_idx = HMAC(K_ek, "…:idx")`
- Payload: AES-256-GCM, fresh 96-bit IV, AAD = `pid | epoch | record id`
- Index tag: `HMAC-SHA256(K_idx, keyword)` truncated to `--tagHex` hex chars (the epoch is not part of the HMAC input)
- CID: CIDv0-formatted identifier over the ciphertext (see limitations)

## Scope and limitations

- Synthetic records only; no real patient data.
- Hyperledger Fabric endorsement/commit latency and live IPFS transfers are **not** measured; all timings are in-memory.
- CIDs follow the CIDv0 format (`Qm…`, 46 chars) but are computed over the ciphertext, not through IPFS DAG hashing.
- `K_master` is derived from the seed for reproducibility; this is benchmark-only and not a key-management design.
- Timings are machine-dependent. Re-run on your own hardware and report the `environment` block next to the numbers.
