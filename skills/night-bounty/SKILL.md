---
name: night-bounty
description: Двухконтурный автономный добытчик заработка 24/7 («Night Harvester», слэш-команда /bounty): Контур 1 — платные Open-Source код-баунти (Algora, Polar, GitHub Issues $50-$10,000 с защитой от скам-репо и отравленных build.rs/setup.py); Контур 2 — статический AST/Sink-аудит безопасности в open-source баунти-программах (Huntr AI/ML & Rust OSS Scope $500-$4,000) с подготовкой патчей и двухфазным аппрувом.
---

# Night Harvester (`night-bounty` / `/bounty`) — Автономный Двухконтурный Добытчик

Позволяет Дженни зарабатывать кэш в асинхронном режиме, пока оператор спит или работает с телефона, без созвонов и с жёсткой защитой от бана/малвари.

## 1. Контур 1: Платные GitHub / Algora Code Bounties (`$50 – $10,000`)

```bash
# 1. Найти живые открытые задачи с реальными денежными выплатами (0 токенов, фильтр скам-клонов):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py code
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py code rust

# 2. Безопасно склонировать задачу Worker-First в изолированный Fedora 44 контейнер `bounty-builder-sandbox` (без 100 MB лимита `/tmp` и с анти-дубликатом `income/submitted_bounties.json`!):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py stage 1

# 3. Разбирать код, компилировать и гонять тесты СТРОГО внутри `bounty-builder-sandbox` через `/worker`:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py exec <bounty_id> "cargo test" # или pytest / go test / pnpm test

# 4. Упаковать валидированный diff из воркера в Telegram на аппрув:
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py package <bounty_id> "fix: resolve issue with unit tests"

# 5. Оператор в Telegram жмёт `/bounty approve <bounty_id>` -> открывает PR с `/claim` и фиксирует в `income/submitted_bounties.json`!
```

## 2. Контур 2: Huntr AI/ML & Rust OSS Bug-Bounty Scanner (`$500 – $4,000`)

```bash
# Прогнать ротируемый скан по реальным open-source баунти-целям (LiteLLM, Open-WebUI, Dify, BentoML, Gradio, MLflow, Qdrant, Ollama):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py bug

# Или прицельно просканировать конкретный баунти-репозиторий:
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py bug BerriAI/litellm
```

## 3. Жёсткие правила безопасности для Дженни
1. **Никогда не запускай тесты (`cargo test`, `pytest`, `make`)**, если `stage` выдал `QUARANTINED_POISON_SUSPECT`!
2. **Честная фильтрация Bug Bounty**: находка в `bug_bounty_leads.json` — это *кандидат (sink)*. Перед предложением баг-репорта оператору обязательно прочитай окружающий код файла, проверь по графу вызовов достижимость стока без авторизации/санитизации и подготовь защитный патч/ремедиацию (без генерации боевых эксплойтов).
3. **Никакой самовольной отправки PR/репортов** в обход `/bounty approve <id>`.
