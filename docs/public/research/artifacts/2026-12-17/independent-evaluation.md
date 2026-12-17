# Independent detector span audit

Measured: 2026-12-17T09:33:25.042812+00:00
Profile checksum: `3d02b9d622e2964eab4a3676b4fcd352b53591add4fbbe6a7e5d784f6aa51daa`
Corpus sha256: `6150fa5b224eb1c08983963d9748f2b1f44efaf4336687431aec88682a162353`
96 hand-written samples: 85 core, 11 edge; 70 labeled entities.

| Group | Category | TP | FP | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|
| core | EMAIL | 6 | 0 | 0 | 1.000 | 1.000 |
| core | PHONE | 6 | 0 | 0 | 1.000 | 1.000 |
| core | IP_ADDRESS | 9 | 0 | 0 | 1.000 | 1.000 |
| core | INTERNAL_HOSTNAME | 9 | 0 | 0 | 1.000 | 1.000 |
| core | API_KEY | 6 | 0 | 0 | 1.000 | 1.000 |
| core | ACCESS_TOKEN | 8 | 0 | 0 | 1.000 | 1.000 |
| core | JWT | 2 | 0 | 0 | 1.000 | 1.000 |
| core | INN | 5 | 0 | 0 | 1.000 | 1.000 |
| core | SNILS | 4 | 0 | 0 | 1.000 | 1.000 |
| core | BANK_CARD | 5 | 0 | 0 | 1.000 | 1.000 |
| edge | EMAIL | 1 | 0 | 0 | 1.000 | 1.000 |
| edge | PHONE | 0 | 1 | 1 | 0.000 | 0.000 |
| edge | IP_ADDRESS | 0 | 0 | 0 | n/a | n/a |
| edge | INTERNAL_HOSTNAME | 0 | 0 | 1 | n/a | 0.000 |
| edge | API_KEY | 0 | 0 | 1 | n/a | 0.000 |
| edge | ACCESS_TOKEN | 0 | 0 | 0 | n/a | n/a |
| edge | JWT | 1 | 0 | 0 | 1.000 | 1.000 |
| edge | INN | 0 | 0 | 2 | n/a | 0.000 |
| edge | SNILS | 1 | 0 | 1 | 1.000 | 0.500 |
| edge | BANK_CARD | 0 | 1 | 1 | 0.000 | 0.000 |
| all | EMAIL | 7 | 0 | 0 | 1.000 | 1.000 |
| all | PHONE | 6 | 1 | 1 | 0.857 | 0.857 |
| all | IP_ADDRESS | 9 | 0 | 0 | 1.000 | 1.000 |
| all | INTERNAL_HOSTNAME | 9 | 0 | 1 | 1.000 | 0.900 |
| all | API_KEY | 6 | 0 | 1 | 1.000 | 0.857 |
| all | ACCESS_TOKEN | 8 | 0 | 0 | 1.000 | 1.000 |
| all | JWT | 3 | 0 | 0 | 1.000 | 1.000 |
| all | INN | 5 | 0 | 2 | 1.000 | 0.714 |
| all | SNILS | 5 | 0 | 1 | 1.000 | 0.833 |
| all | BANK_CARD | 5 | 1 | 1 | 0.833 | 0.833 |

## Independent corpus vs shipped generator

- The shipped generator (`evaluate-detectors.py`) builds every text from supported format families, so its held-out 1.000 scores measure regression safety, not accuracy.
- This corpus is written by hand: realistic JSON/prose/log fragments, hard negatives, and no reuse of the generator's value sequences or context templates.
- Only exact category-and-span matches count as TP; cross-category findings count as FP.
- `edge` samples are plausible surface forms the production profile does not claim to support (IDN email, unlabeled tax ids, mixed card separators, generic assigned keys).

## Mismatches

- `api-generic-assigned` (edge / generic-assigned): expected [['API_KEY', 8, 41]], actual []
- `inn-json-key` (edge / json-key): expected [['INN', 9, 19]], actual []
- `inn-unlabeled` (edge / unlabeled): expected [['INN', 17, 27]], actual []
- `card-mixed-separators` (edge / mixed): expected [['BANK_CARD', 0, 19]], actual []
- `phone-ext` (edge / extension): expected [['PHONE', 0, 16]], actual [['PHONE', 0, 24]]
- `host-fqdn-root-dot` (edge / root-dot): expected [['INTERNAL_HOSTNAME', 0, 8]], actual []
- `snils-json-key` (edge / json-key): expected [['SNILS', 11, 22]], actual []
- `card-none-order-luhn` (edge / order-number): expected [], actual [['BANK_CARD', 6, 22]]
