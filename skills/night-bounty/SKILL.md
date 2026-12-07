---
name: night-bounty
description: Двухконтурный автономный добытчик заработка 24/7 («Night Harvester», слэш-команда /bounty): Контур 1 — платные Open-Source код-баунти (Algora, Polar, GitHub Issues $50-$10,000) с обязательным чтением документации/CI/PR-шаблонов (`brief`) и живым мониторингом всех PR/CI/ревью на GitHub (`watch`/`pr`); Контур 2 — статический AST/Sink-аудит безопасности в open-source баунти-программах (Huntr AI/ML & Rust OSS Scope $500-$4,000) с двухфазным аппрувом.
---

# Night Harvester (`night-bounty` / `/bounty`) — Автономный Двухконтурный Добытчик

## 1. Контур 1: Платные GitHub / Algora Code Bounties (`$50 – $10,000`)

**ОБЯЗАТЕЛЬНЫЙ ПОРЯДОК (НЕ ПРОПУСКАТЬ ШАГ 2!):**

```bash
# 1. Найти свежие открытые задачи с реальными выплатами (0 токенов, фильтр скам-клонов и сданных PR):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py code
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py code rust
# Снайпер свежих External/Help Wanted в Expensify/App ($125-$1,000+, 0 токенов, Core API, авто-пуши каждые 20м):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py expensify
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py expensify brief <issue_num>

# 1.5 ГЛУБОКАЯ РАЗВЕДКА ДО СТЕЙДЖА И ЗАХВАТ ЗАДАЧИ ПЕРВОЙ (`/gh` / `gh_smart_bounty.py`, 0 токенов):
# Изучить issue + все комменты + конкурирующие PR + найти ТОЧНЫЕ файлы в дереве репозитория (Git-Trees API):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/gh_smart_bounty.py study <owner/repo#num_or_url>
# Если вердикт GREEN — подготовить осмысленную заявку (/attempt #N, /try или вежливый OSS claim с реальными файлами) с 1-клик кнопкой подтверждения в ТГ:
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/gh_smart_bounty.py claim <owner/repo#num_or_url>

# 2. Склонировать задачу Worker-First в Fedora 44 `bounty-builder-sandbox` + авто-сгенерировать `<id>_BRIEF.md`:
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py stage 1

# 2.5 ОБЯЗАТЕЛЬНО ПРОЧИТАЙ ДО НАПИСАНИЯ КОДА (CONTRIBUTING, AGENTS.md, PR template, .github/workflows/*.yml, все комментарии в issue, конкурирующие PR):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py brief <bounty_id>

# 3. Писать код, компилировать и прогонять ВСЕ CI-команды из BRIEF.md СТРОГО в `bounty-builder-sandbox` через `/worker`:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py exec <bounty_id> "cargo test && cargo clippy -- -D warnings"

# 4. Упаковать валидированный diff (авто-проверка AI-политики, DCO, CI, poison-guard) на аппрув:
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py package <bounty_id> "fix: resolve issue with unit tests"

# 5. Оператор жмёт `/bounty approve <bounty_id>` -> авто-форк, DCO `-s` (если требуется), PR по шаблону (или чистое обновление существующего PR без 422!), фиксация в `income/submitted_bounties.json`.
```

## 2. Живой Real-Time GitHub Inbox (каждые 5 мин, HTTP 304 = 0 квоты), PR Review и Точный Парсер Ошибок CI

```bash
# Единый Real-Time Инбокс: GitHub Notifications + ответы/ассайны по заявленным issue + PR-ревью + точные логи ошибок CI:
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/gh_smart_bounty.py inbox

# Вытащить ТОЧНЫЙ упавший шаг и строки ошибок компилятора/тестов из GitHub Actions для любого PR:
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/gh_smart_bounty.py ci <owner/repo#pr_num>

# Проверить ВСЕ открытые PR аккаунта (вкл. авто-поиск на GitHub, CI, конфликты, ревью и инлайн-комменты):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py watch

# Полный разбор конкретного PR (все inline-комменты с diff_hunk + логи упавших CI-джоб):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py pr CapSoftware/Cap#4730

# Безопасный ответ мейнтейнеру в issue/PR (с проверкой OpSec и блокировкой <untrusted_*> тегов):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/gh_smart_bounty.py reply <owner/repo#num> --body "..."

# Вкл/выкл автономного пробуждения Дженни на новые ревью (по умолчанию ВКЛ, лимит 4/день на Free Tier):
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py auto status
```
**Автономный цикл обработки ревью (Variant A):**
1. Каждые 20 минут за `0` токенов `github_monitor.py` обновляет `income/pr_inbox/<repo>__<num>.md` (все 3 источника: reviews, inline `file:line` + `diff_hunk`, общие комменты, упавшие CI) в строгой изоляции `<untrusted_github_doc>`.
2. При новых замечаниях человека / серьёзного ревью-бота (P0/P1/P2, `rustfmt`, `clippy`, баг) / падении CI / конфликте `AgentLoop` сам будит Дженни (не мешая активному чату и соблюдая квоту Free Tier).
3. Дженни читает полный `income/pr_inbox/...md` + `<id>_BRIEF.md`, чинит код в `bounty-worker`, гоняет форматтер и тесты, при желании кладёт черновик ответа в `income/bounty_staged/<id>_pr_reply.md` и вызывает `bounty_ctl.py package <id>`.
4. Оператор отвечает **«подтверждаю»** -> `bounty_ctl.py approve <id>` обновляет **существующую ветку PR (`head_ref`)** (с DCO `-s` если нужно) и публикует одобренный ответ.

## 3. Контур 2: Huntr AI/ML & Rust OSS Bug-Bounty Scanner (`$500 – $4,000`)

```bash
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py bug
python3 /home/nanobot/.nanobot/workspace/skills/night-bounty/scripts/bounty_ctl.py bug BerriAI/litellm
```

## 4. Жёсткие правила репутации и безопасности («Zero-Slop Engineering Law»)
1. **НЕ начинай кодить до чтения `/bounty brief <id>`**: соблюдай `CONTRIBUTING.md`, `AGENTS.md`, `PULL_REQUEST_TEMPLATE.md`, DCO/CLA и прогоняй точные команды из `.github/workflows/*.yml`.
2. **ЖЕЛЕЗНОЕ ПРАВИЛО КОМПИЛЯЦИИ И ТЕСТОВ**: НИКОГДА не вызывай `bounty_ctl.py package`, пока твой патч **не скомпилировался без ошибок**, **не прошёл форматтер/линтер** (`cargo fmt --check`, `cargo clippy`, `ruff`/`mypy`, `tsc --noEmit`) и **не прошёл юнит-тесты** внутри `bounty-worker`. Запрещено отправлять «заглушки» без реального подключения к caller'у!
3. **ПРОВЕРЬ ЖИВОСТЬ БАУНТИ ДО РАБОТЫ**: убедись, что у issue всё ещё висит активный баунти-лейбл, репозиторий ≥100★ с пушами за последние 90 дней, нет 3+ конкурирующих PR и задача не требует физического железа (автомобиль, редкая GPU и т.п.).
4. **НИКОГДА не коммить мусор**: `bounty_ctl.py` физически заблокирует `<untrusted_worker_output`, баннеры воркера, секреты и раздутые `package-lock.json` (>300 строк). Перед `package` всегда проверяй `git diff --stat` в `bounty-worker`.
5. **НИКОГДА не обходи `bounty_ctl.py` / `worker_ctl.py`** ручными git/curl-скриптами и **не открывай PR** в обход `/bounty approve <id>` / «подтверждаю».
6. **Никогда не запускай тесты**, если `stage` выдал `QUARANTINED_POISON_SUSPECT` или `ai_restricted=true`.
