# Synthetic detector evaluation

Measured: 2026-12-17T09:24:08.081328+00:00
Profile checksum: `3d02b9d622e2964eab4a3676b4fcd352b53591add4fbbe6a7e5d784f6aa51daa`

6000 deterministic samples; 300 positive + 300 negative per category; tuning: 100 + 100, held-out: 200 + 200. Exact category and Python Unicode spans are scored.

| Split | Category | TP | FP | FN | Precision | Recall | Value coverage | Expanded spans |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| tuning | EMAIL | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | PHONE | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | IP_ADDRESS | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | INTERNAL_HOSTNAME | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | API_KEY | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | ACCESS_TOKEN | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | JWT | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | INN | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | SNILS | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| tuning | BANK_CARD | 100 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | EMAIL | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | PHONE | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | IP_ADDRESS | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | INTERNAL_HOSTNAME | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | API_KEY | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | ACCESS_TOKEN | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | JWT | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | INN | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | SNILS | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| heldout | BANK_CARD | 200 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |

## Interpretation and limits

- Goal: precision and recall >= 0.95 on held-out examples, reported separately per category.
- Every unexpected category/span is counted as a false positive, including cross-category findings.
- Value coverage separately measures whether the whole labeled value is covered by a finding of its category; an expanded span may mask the value safely while losing context. It does not replace exact-span precision/recall.
- JSON mismatches contain sample IDs and offsets, never copies of submitted values.
- Samples are generated from supported formats and hard negatives; rendered texts and context templates are disjoint across partitions. Phone values can recur within finite fictional ranges, and format families overlap. This is a regression/coverage set, not an independent real-world benchmark.
- The held-out labels are generated before evaluation. If these cases drive detector changes, treat this set as regression data and obtain a fresh independent corpus before claiming validated production accuracy.
- No online key validation, production data, real credentials, external LLM, or network is used.
- Encodings, zero-width characters, deliberate obfuscation, novel secret formats and context reconstruction remain limitations; syntactic detection cannot establish that an API key is genuine or that masking removes all identifying context.
