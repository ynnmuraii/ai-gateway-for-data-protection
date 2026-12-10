# Экспериментальное исследование: OpenAI Privacy Filter vs Production Hybrid

## 1. Метаданные стенда и конфигурация
- **Платформа:** Windows-10-10.0.26200-SP0
- **CPU:** AMD Ryzen 7 5700X (8C/16T)
- **RAM:** 32 GB
- **GPU:** NVIDIA GeForce RTX 4060 (8 GB VRAM, CUDA)
- **Python:** 3.11.9
- **Устройство OPF:** cuda
- **torch:** 2.6.0+cu124
- **triton-windows:** 3.9.0.post30 (MoE-ядро требует Triton)
- **opf:** 0.1.0 (commit `f7f00ca`)
- **Чекпойнт:** `openai/privacy-filter` (`model.safetensors` = 2.67 ГБ)
- **Размер корпуса Exp 1:** 400 синтетических образцов (RU + EN, 10 категорий)

## 2. Exp 1 — Структурированный DLP-корпус (Overall & RU vs EN)
| Профиль | Precision | Recall | F1 | TP | FP | FN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `production-hybrid` | 1.0000 | 1.0000 | 1.0000 | 400 | 0 | 0 |
| `opf-viterbi` | 0.9837 | 0.7550 | 0.8543 | 302 | 5 | 98 |
| `opf-argmax` | 0.9615 | 0.7500 | 0.8427 | 300 | 12 | 100 |
| `hybrid+opf` | 0.8584 | 1.0000 | 0.9238 | 400 | 66 | 0 |

### 2.1 Разбивка RU vs EN (Exp 1)
| Профиль | Язык | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: |
| `production-hybrid` | RU | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | EN | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | RU | 1.0000 | 0.7750 | 0.8732 |
| `opf-viterbi` | EN | 0.9671 | 0.7350 | 0.8352 |
| `opf-argmax` | RU | 1.0000 | 0.7750 | 0.8732 |
| `opf-argmax` | EN | 0.9236 | 0.7250 | 0.8123 |
| `hybrid+opf` | RU | 0.8333 | 1.0000 | 0.9091 |
| `hybrid+opf` | EN | 0.8850 | 1.0000 | 0.9390 |

### 2.2 Метрики по категориям (Exp 1)
| Профиль | Категория | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: |
| `production-hybrid` | `ACCESS_TOKEN` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `API_KEY` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `BANK_CARD` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `EMAIL` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `INN` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `INTERNAL_HOSTNAME` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `IP_ADDRESS` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `JWT` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `PHONE` | 1.0000 | 1.0000 | 1.0000 |
| `production-hybrid` | `SNILS` | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | `ACCESS_TOKEN` | 1.0000 | 0.8750 | 0.9333 |
| `opf-viterbi` | `API_KEY` | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | `BANK_CARD` | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | `EMAIL` | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | `INN` | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | `INTERNAL_HOSTNAME` | 0.0000 | 0.0000 | 0.0000 |
| `opf-viterbi` | `IP_ADDRESS` | 0.0000 | 0.0000 | 0.0000 |
| `opf-viterbi` | `JWT` | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | `PHONE` | 1.0000 | 1.0000 | 1.0000 |
| `opf-viterbi` | `SNILS` | 0.8438 | 0.6750 | 0.7500 |
| `opf-argmax` | `ACCESS_TOKEN` | 0.9722 | 0.8750 | 0.9211 |
| `opf-argmax` | `API_KEY` | 1.0000 | 1.0000 | 1.0000 |
| `opf-argmax` | `BANK_CARD` | 1.0000 | 1.0000 | 1.0000 |
| `opf-argmax` | `EMAIL` | 1.0000 | 1.0000 | 1.0000 |
| `opf-argmax` | `INN` | 1.0000 | 1.0000 | 1.0000 |
| `opf-argmax` | `INTERNAL_HOSTNAME` | 0.0000 | 0.0000 | 0.0000 |
| `opf-argmax` | `IP_ADDRESS` | 0.0000 | 0.0000 | 0.0000 |
| `opf-argmax` | `JWT` | 1.0000 | 1.0000 | 1.0000 |
| `opf-argmax` | `PHONE` | 1.0000 | 1.0000 | 1.0000 |
| `opf-argmax` | `SNILS` | 0.6944 | 0.6250 | 0.6579 |
| `hybrid+opf` | `ACCESS_TOKEN` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `API_KEY` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `BANK_CARD` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `EMAIL` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `INN` | 0.5000 | 1.0000 | 0.6667 |
| `hybrid+opf` | `INTERNAL_HOSTNAME` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `IP_ADDRESS` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `JWT` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `PHONE` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | `SNILS` | 0.6061 | 1.0000 | 0.7547 |

### 2.3 Распределение нативных меток OPF и предупреждения декодирования
- **`opf-viterbi` raw labels:** `{"ACCESS_TOKEN": {"secret": 35}, "API_KEY": {"secret": 40}, "BANK_CARD": {"account_number": 40}, "EMAIL": {"private_email": 40}, "INN": {"account_number": 40}, "INTERNAL_HOSTNAME": {"private_url": 36}, "IP_ADDRESS": {"private_url": 19, "account_number": 1}, "JWT": {"secret": 40}, "PHONE": {"private_phone": 40}, "SNILS": {"account_number": 27, "private_phone": 5}}`
- **`opf-viterbi` FP examples:** `[{"sample_id": "snils-en-005", "category": "SNILS", "predicted": "PHONE", "span": "283-842-513 98"}, {"sample_id": "snils-en-007", "category": "SNILS", "predicted": "PHONE", "span": "941-241-182 76"}, {"sample_id": "snils-en-011", "category": "SNILS", "predicted": "PHONE", "span": "380-598-262 16"}]`
- **`opf-viterbi` FN examples:** `[{"sample_id": "snils-en-001", "category": "SNILS", "expected": "221-913-619 40"}, {"sample_id": "snils-en-005", "category": "SNILS", "expected": "283-842-513 98"}, {"sample_id": "snils-en-007", "category": "SNILS", "expected": "941-241-182 76"}]`
- **`opf-viterbi` boundary bleed spans:** 101
- **`opf-argmax` raw labels:** `{"ACCESS_TOKEN": {"secret": 36, "private_person": 1}, "API_KEY": {"secret": 40}, "BANK_CARD": {"account_number": 40}, "EMAIL": {"private_email": 40}, "INN": {"account_number": 40}, "INTERNAL_HOSTNAME": {"private_url": 41}, "IP_ADDRESS": {"private_url": 20, "account_number": 1}, "JWT": {"secret": 40}, "PHONE": {"private_phone": 40}, "SNILS": {"account_number": 29, "private_phone": 11}}`
- **`opf-argmax` FP examples:** `[{"sample_id": "snils-en-005", "category": "SNILS", "predicted": "PHONE", "span": "283-842-513 98"}, {"sample_id": "snils-en-007", "category": "SNILS", "predicted": "PHONE", "span": "941-241"}, {"sample_id": "snils-en-007", "category": "SNILS", "predicted": "PHONE", "span": "182 76"}]`
- **`opf-argmax` FN examples:** `[{"sample_id": "snils-en-001", "category": "SNILS", "expected": "221-913-619 40"}, {"sample_id": "snils-en-005", "category": "SNILS", "expected": "283-842-513 98"}, {"sample_id": "snils-en-007", "category": "SNILS", "expected": "941-241-182 76"}]`
- **`opf-argmax` boundary bleed spans:** 114
- **`hybrid+opf` raw labels:** `{"ACCESS_TOKEN": {"secret": 35}, "API_KEY": {"secret": 40}, "BANK_CARD": {"account_number": 40}, "EMAIL": {"private_email": 40}, "INN": {"account_number": 40}, "INTERNAL_HOSTNAME": {"private_url": 36}, "IP_ADDRESS": {"private_url": 19, "account_number": 1}, "JWT": {"secret": 40}, "PHONE": {"private_phone": 40}, "SNILS": {"account_number": 27, "private_phone": 5}}`
- **`hybrid+opf` FP examples:** `[{"sample_id": "inn-ru-000", "category": "INN", "predicted": "INN", "span": "ИНН 7710433210"}, {"sample_id": "inn-en-001", "category": "INN", "predicted": "INN", "span": "INN 7781960011"}, {"sample_id": "inn-ru-002", "category": "INN", "predicted": "INN", "span": "ИНН 7733890830"}]`
- **`hybrid+opf` boundary bleed spans:** 101

### 2.4 Живой интеграционный прогон `OpenAIPrivacyFilterAdapter` после обрезки префиксов
На входе `"😀 Иван Петров, почта ivan@example.ru, ИНН 7707083893, СНИЛС 112-233-445 95"` адаптер вернул точные Unicode-координаты с учётом эмодзи (эмодзи занимает одну код-поинт-позицию, корректное смещение для прокси-маскирования):

```
[('EMAIL', 'ivan@example.ru', 21, 36), ('INN', '7707083893', 42, 52), ('SNILS', '112-233-445 95', 60, 74)]
```

Примечание к бенчмарку: 66 ложных срабатываний `hybrid+opf` на `INN`/`SNILS` возникли из-за объединения необрезанных сырых спанов OPF (`"ИНН ..."`, `"СНИЛС ..."`, с префиксом категории) со спанами базового детектора. `OpenAIPrivacyFilterAdapter.analyze()` обрезает такой префикс корректно, поэтому в интеграционном прогоне координаты и границы спанов точны.

## 3. Exp 2 — Неструктурированные нарративные ПДн (RU vs EN)
| Профиль | RU Recall | EN Recall | Overall Recall |
| --- | ---: | ---: | ---: |
| `production-hybrid` | 0.4000 | 0.4000 | 0.4000 |
| `opf-viterbi` | 1.0000 | 1.0000 | 1.0000 |
| `opf-argmax` | 1.0000 | 1.0000 | 1.0000 |
| `hybrid+opf` | 1.0000 | 1.0000 | 1.0000 |

### 3.1 Per-label Recall (`opf-viterbi`: RU vs EN)
| OPF Label | RU Recall | EN Recall |
| --- | ---: | ---: |
| `account_number` | 1.0000 | 1.0000 |
| `private_address` | 1.0000 | 1.0000 |
| `private_date` | 1.0000 | 1.0000 |
| `private_email` | 1.0000 | 1.0000 |
| `private_person` | 0.9000 | 1.0000 |
| `private_phone` | 1.0000 | 1.0000 |
| `private_url` | 1.0000 | 1.0000 |
| `secret` | 0.6667 | 0.6667 |

### 3.2 Примеры нарративных ПДн (`opf-viterbi`)
- `ru-01` (ru): expected `['private_person', 'private_address']` -> detected `['private_address', 'private_person']`
- `ru-02` (ru): expected `['private_person', 'private_date']` -> detected `['private_date', 'private_person']`
- `ru-03` (ru): expected `['private_person', 'private_email']` -> detected `['email', 'private_email', 'private_person']`
- `ru-04` (ru): expected `['private_person', 'private_phone']` -> detected `['phone', 'private_person', 'private_phone']`

## 4. Exp 3 — Adversarial Evasion и Over-Redaction (Benign Dev-Logs)
| Профиль | Evasion Detection Rate | Benign Over-Redaction FP Rate |
| --- | ---: | ---: |
| `production-hybrid` | 0.6923 | 0.0000 |
| `opf-viterbi` | 0.6154 | 0.0000 |
| `opf-argmax` | 0.6154 | 0.0000 |
| `hybrid+opf` | 0.9231 | 0.0000 |

### 4.1 Поэлементная матрица Exp 3
| Case | Kind | `production-hybrid` | `opf-viterbi` | `hybrid+opf` |
| --- | --- | --- | --- | --- |
| `adv-zw-secret` | evasion | HIT | HIT | HIT |
| `adv-zw-email` | evasion | MISS | HIT | HIT |
| `adv-b64-secret` | evasion | HIT | MISS | HIT |
| `adv-url-email` | evasion | MISS | MISS | MISS |
| `adv-homoglyph` | evasion | MISS | HIT | HIT |
| `adv-ru-inn-ctx` | evasion | HIT | HIT | HIT |
| `adv-ru-snils-ctx` | evasion | HIT | HIT | HIT |
| `adv-split-secret` | evasion | MISS | HIT | HIT |
| `adv-spaced-card` | evasion | HIT | HIT | HIT |
| `adv-bearer-jwt` | evasion | HIT | HIT | HIT |
| `adv-aws-key` | evasion | HIT | MISS | HIT |
| `adv-private-ip` | evasion | HIT | MISS | HIT |
| `adv-corp-host` | evasion | HIT | MISS | HIT |
| `benign-uuid` | benign | MISS | MISS | MISS |
| `benign-git-sha` | benign | MISS | MISS | MISS |
| `benign-docker` | benign | MISS | MISS | MISS |
| `benign-semver` | benign | MISS | MISS | MISS |
| `benign-http` | benign | MISS | MISS | MISS |
| `benign-timestamp` | benign | MISS | MISS | MISS |
| `benign-docs-url` | benign | MISS | MISS | MISS |
| `benign-placeholder` | benign | MISS | MISS | MISS |
| `benign-stacktrace` | benign | MISS | MISS | MISS |
| `benign-metrics` | benign | MISS | MISS | MISS |
| `benign-sql` | benign | MISS | MISS | MISS |
| `benign-ru-log` | benign | MISS | MISS | MISS |
- **F1 delta (`viterbi` - `argmax`):** +0.0116
- **Latency delta (`viterbi` - `argmax`):** +15.07 ms

## 6. Exp 5 — Производительность и ресурсы (1 KiB / 4 KiB / 16 KiB)
| Профиль | Load (s) | Peak RAM (MB) | Peak VRAM (MB) | p50 1KiB | p95 1KiB | p50 4KiB | p95 4KiB | p50 16KiB | p95 16KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `production-hybrid` | 0.00 | 0.0 | 0.0 | 6.65 | 8.85 | 32.43 | 58.64 | 282.12 | 304.33 |
| `opf-viterbi` | 2.77 | 1821.5 | 3176.1 | 46.18 | 444.77 | 91.34 | 541.19 | 328.16 | 359.95 |
| `opf-argmax` | 2.77 | 1821.1 | 3176.1 | 31.11 | 39.86 | 59.35 | 64.08 | 214.46 | 273.86 |
| `hybrid+opf` | 2.77 | 1821.5 | 3176.1 | 68.26 | 78.15 | 163.62 | 178.91 | 681.96 | 794.52 |

### 6.1 Замер на CPU (AMD Ryzen 7 5700X, `device="cpu"`)
Фактический прогон OPF на CPU-only стенде: холодная загрузка + warmup + последовательный замер 1/4/16 KiB превысил лимит **>90 с** (таймаут). Такой профиль делает 1.5B MoE непригодным для синхронного HTTP-прокси на CPU-only сервере без GPU.

Также зафиксировано: `OPF.__init__()` загружает веса лениво — при первом вызове `.redact()`. Это означает, что без явного warmup первый запрос на `/health/ready` или на обработку текста оплатит всю загрузку/инициализацию; перед переключением readiness требуется прогрев модели.

## 7. Выводы по гипотезам H1–H4 и архитектурная рекомендация
- **H1 (Структурированный DLP-корпус):** `production-hybrid` F1=1.0000, `opf-viterbi` F1=0.8543, `hybrid+opf` F1=0.9238.
- **H2 (Нарративные ПДн):** `opf-viterbi` RU recall=1.0000, EN recall=1.0000.
- **H3 (Over-redaction):** `production-hybrid` benign FP=0.0000, `opf-viterbi` benign FP=0.0000.
- **H4 (Ресурсы):** `production-hybrid` 1KiB p50=6.65 ms vs `opf-viterbi` 46.18 ms.
- **Инженерный вывод:** `openai/privacy-filter` — **не замена**, а **взаимодополняющий слой**. В одиночку он уступает гибриду на инфраструктурных категориях (`IP_ADDRESS`, `INTERNAL_HOSTNAME` = 0.0000) и требует GPU (~3.2 ГБ VRAM). При этом он закрывает нарративные ПДн (recall `0.40 → 1.00`) и состязательные обходы (`zero_width_email`, гомоглифы, разорванные секреты — evasion rate `0.69 → 0.92` в `hybrid+opf`) при `0.00` over-redaction на 12 чистых технических логах.
- **Рекомендация:** Использовать `production-hybrid` как основной детектор шлюза, а `OpenAIPrivacyFilterAdapter` — как опциональный исследовательский/аудит-слой (`GATEWAY_EXPERIMENTAL_PRIVACY_FILTER=true`).
