---
name: self-modify
description: Bastion Self-Evolution 2.0 (`/evolve`) — безопасная автономная самооптимизация и самомодификация Дженни с 0-токенным AST/телеметрия-аудитом (`audit`), неизменяемым ядром безопасности (Security Kernel Lock), OpSec/Truncation/Test-гейтами, 1-словным аппрувом («подтверждаю»), авто-бэкапом и мгновенным откатом (`AUTO-ROLLBACK`).
---

# Bastion Self-Evolution 2.0 (`self-modify` / `/evolve`)

Этот скилл позволяет Дженни **находить собственные узкие места, оптимизировать скрипты, чинить баги и эволюционировать** — строго под двухфазной броней с неизменяемым ядром безопасности (Immutable Security Kernel) и мгновенным авто-откатом.

## 1. Неизменяемое ядро безопасности (Security Kernel Lock)
`evolve_manager.py` физически запрещает изменять:
- секреты и конфиги (`.secrets.env`, `.gemini_keys.json`, `.browser_token`, `.synapse_token`, `.worker_token`, `config.json`, `.ssh/`);
- защитные барьеры (`telegram_runtime.py`, `telegram_manifest.py`, `key_tier.py`, `core/security/`, `evolve_manager.py`, `self_optimizer.py`).
Все остальные скиллы (`skills/*`), радары, парсеры, промпты и прикладные модули `core/` можно и нужно постоянно улучшать!

## 2. Полный цикл автономной самооптимизации (4 шага)

### Шаг 1: 0-токенный аудит узких мест (`audit`)
Перед тем как что-то улучшать, найди реальные метрические проблемы (висящие вызовы без `timeout=`, голые `except:`, медленные/упавшие кроны, раздутые файлы, хотспоты квот):
```bash
python3 /home/nanobot/.nanobot/workspace/skills/self-modify/scripts/evolve_manager.py audit
```
Бэклог сохраняется в `memory/self_optimization_backlog.json`.

### Шаг 2: Подготовка улучшенной версии в `/tmp` и проверка
Запиши обновлённый файл в `/tmp/proposed_upgrade.py` и подготовь изолированную команду проверки (без shell-метасимволов, например `python3 -m py_compile /tmp/proposed_upgrade.py` или юнит-тест).

### Шаг 3: Предложение патча в песочнице (`propose`)
```bash
python3 /home/nanobot/.nanobot/workspace/skills/self-modify/scripts/evolve_manager.py propose \
  "perf: add bounded timeout to HTTP fetch" \
  "skills/<skill-name>/scripts/<script.py>" \
  "/tmp/proposed_upgrade.py" \
  --test-cmd "python3 /tmp/test_upgrade.py"
```
Что проверяет песочница **до** показа оператору:
1. **Security Kernel Lock** (путь не в запрещённом списке, нет `..`).
2. **OpSec & Artifact Gate** (0 сырых ключей/токенов, 0 тегов `<untrusted_*>`).
3. **Truncation Guard** (защита от случайного обрезания большого файла).
4. **Syntax + Test Gate** (`py_compile` / `bash -n` / `json.loads` + `--test-cmd`).

Покажи оператору `prop_...` и diff в Telegram — оператор может одобрить просто словом **«подтверждаю»** (или `/evolve approve prop_...`).

### Шаг 4: Применение + Авто-Бэкап + `AUTO-ROLLBACK`
По слову **«подтверждаю»** или `/evolve approve <id>`:
1. Снимается свежий бэкап + копия старого файла.
2. Файл атомарно накатывается на диск.
3. Прогоняются `lab_doctor.py` + `--test-cmd`.
4. При малейшем сбое — **мгновенный `AUTO-ROLLBACK`** без потерь.
5. При `🟢 100% COMBAT READY` — чистый Git-коммит.

## Команды оператора в Telegram (`0` токенов):
- `/evolve audit` — 0-токенный AST и телеметрия-аудит узких мест Дженни.
- `/evolve` (или `/evolve list`) — журнал предложений и применённых апгрейдов.
- `/evolve diff [id]` — полный Unified Diff.
- **«подтверждаю»** / `/approve prop_...` / `/evolve approve <id>` — безопасно накатить апгрейд.
- `/evolve reject <id>` — отклонить.
- `/evolve rollback` — мгновенно откатить последний апгрейд в 1 клик.
