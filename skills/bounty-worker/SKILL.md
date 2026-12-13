---
name: bounty-worker
description: Изолированный Fedora 44 контейнер-сборщик `bounty-builder-sandbox` (`bounty-worker:18798` по мосту `botz-worker-ipc`) с нативными компиляторами Rust (`cargo`/`rustc`/`clippy`), Clang/GCC/CMake, Go, Node.js/npm и Python/`pytest` для безопасной сборки, тестирования и упаковки патчей по сторонним репозиториям и баунти.
---

# Bounty-Builder-Sandbox (`bounty-worker` Bridge)

У тебя поднят выделенный изолированный контейнер **`bounty-builder-sandbox`** на свежей **`Fedora 44`** под непривилегированным пользователем `builder` (`uid=1000`, `read_only` rootfs, `6 GB` RAM, `4 CPU`), соединённый с тобой внутренним RPC-мостом `botz-worker-ipc` (`http://bounty-worker:18798`, токен в `.worker_token` подхватывается автоматически!).

Во внешнем контейнере **нет** доступа к твоим секретам (`.secrets.env`, `.ssh`, `.gemini_keys.json`) и `synapse-redis`, но есть прямой выход в интернет для `git clone`, `cargo test` (`crates.io`), `go mod download`, `pip` и `npm`, а также постоянный кэш пакетов в `/work/cache`.

## Быстрые команды моста (`worker_ctl.py` / `/worker`)

```bash
# 1. Проверить статус контейнера, свободное место и версии всех компиляторов:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py status

# 2. Склонировать внешний репозиторий в изолированный воркспейс `/work/repos/<ws_id>` (с авто-проверкой build.rs/setup.py):
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py clone https://github.com/owner/repo.git my_bounty

# 3. Запустить компиляцию, линтер или тесты внутри Fedora 44 под пользователем builder:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py exec my_bounty "cargo test --quiet"
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py exec scratch "clang++ -O3 -std=c++20 poc.cpp -o poc && ./poc"

# 4. Прочитать или перезаписать пропатченный файл внутри воркспейса сборщика:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py read my_bounty src/lib.rs
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py write my_bounty src/lib.rs /tmp/patched_lib.rs

# 5. Выгрузить готовый git diff прямо в файл патча в твоём воркспейсе:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py diff my_bounty --export /home/nanobot/.nanobot/workspace/income/bounty_staged/my_bounty.patch

# 6. Очистить воркспейс после завершения задачи:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-worker/scripts/worker_ctl.py clean my_bounty
```
