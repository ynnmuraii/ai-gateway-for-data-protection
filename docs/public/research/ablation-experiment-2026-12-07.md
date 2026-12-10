# Отчёт по абляционному и состязательному исследованию (H1–H4)

## Эксперимент 1: Корпус 6 000 примеров (RU/EN + корпоративные словари)

| Профиль | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| rules-only | 4000 | 6000 | 1000 | 0.4 | 0.8 | 0.5333 |
| rules+validators | 3000 | 1000 | 2000 | 0.75 | 0.6 | 0.6667 |
| production-hybrid | 5000 | 0 | 0 | 1.0 | 1.0 | 1.0 |
| experimental-contextual | 5000 | 0 | 0 | 1.0 | 1.0 | 1.0 |

## Эксперимент 2: Состязательная матрица обхода

| Кейс | rules-only | rules+validators | production-hybrid | experimental-contextual |
|---|---|---|---|---|
| zero_width_email | False | False | False | False |
| zero_width_api_key | False | False | True | True |
| base64_api_key | False | False | True | True |
| mixed_case_dict | False | False | True | True |
| contextual_unlabeled_inn | False | False | False | True |
| contextual_unlabeled_snils | False | False | False | True |
| known_bypass_url_encoded | False | False | False | False |
| known_bypass_homoglyph | False | False | False | False |

## Эксперимент 3 (H2): Сохранение диагностической полезности

- Детерминированные HMAC-маркеры: coreference=1.0, non_sensitive=1.0
- Наивный `[REDACTED]`: coreference=0.0

## Эксперимент 4 (H1/H4): Задержка CPU (p50 / p95 мс)

| Профиль | 1 KiB (p50/p95) | 4 KiB (p50/p95) | 16 KiB (p50/p95) |
|---|---:|---:|---:|
| rules-only | 0.2 / 0.255 | 0.732 / 1.109 | 2.976 / 4.964 |
| rules+validators | 0.132 / 0.22 | 0.535 / 0.606 | 2.162 / 3.863 |
| production-hybrid | 8.001 / 10.7 | 32.495 / 38.21 | 175.69 / 233.064 |
| experimental-contextual | 78.104 / 93.941 | 300.656 / 329.216 | 1219.271 / 1277.327 |
