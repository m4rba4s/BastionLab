---
name: elf-reverser
description: Универсальный реверс-инжиниринг ELF / Windows PE (.exe, .dll, .sys) / шеллкодов, ассемблирование (Keystone), дизассемблирование (Capstone), эмуляция CPU (Unicorn), Z3 SMT-солвер / деобфускация MBA и кросс-компиляция C/C++ в Linux ELF64 и Windows PE64.
---

# Binary Reverse-Engineering, Unicorn Emulation & Z3 SMT Workbench (`elf-reverser`)

Этот скилл объединяет статический и динамический бинарный анализ (`LIEF`, `pefile`, `pyelftools`, `Capstone`, `Keystone`, `Unicorn`, `Z3 SMT Solver`, `SymPy`) и встроенный кросс-компилятор **Clang 22 / Zig CC** (`gcc`, `g++`, `x86_64-w64-mingw32-gcc`).

## 1. Глубокий триаж ELF / Windows PE / DLL / Шеллкодов (`triage_binary.py` / команда `/elf`)

Автоматически определяет формат (`ELF64`, `PE32+ .exe/.dll`, сырой шеллкод), считает **энтропию Шеннона $H(X)$** по секциям (выявляя пакеры/шифрование и `RWX`-секции), разбирает IAT/EAT и TLS Callbacks в Windows PE, проверяет защитные флаги (`PIE/ASLR`, `NX/DEP`, `RELRO`, `CFG`, `Canary`), дизассемблирует точку входа через `Capstone` и ищет ROP/Syscall-гаджеты:
```bash
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/triage_binary.py /path/to/binary_or_dll
```

## 2. Интерактивный RE-Верстак: Ассемблер, Эмулятор CPU, Z3 Деобфускатор и Компилятор (`re_workbench.py` / команда `/re`)

Запускай через `exec` или кнопкой `/re` в Telegram (0 токенов):
```bash
# 1. Ассемблирование x86_64 / ARM64 + проверка Badchars (\x00, \x0a, \x0d) + генерация C/Rust массивов:
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py asm x64 "xor rdi, rdi; mov eax, 60; syscall"

# 2. Дизассемблирование шеллкода / хекс-дампов (Capstone):
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py disasm x64 "4831ffb83c0000000f05"

# 3. Эмуляция кода на изолированном процессоре (Unicorn Engine x64/ARM64) с пошаговой трассировкой и дампом всех регистров:
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py emu x64 "xor rdi, rdi; mov eax, 0x1337; shl rax, 4; or rax, 5; syscall"

# 4. Формальная деобфускация Mixed Boolean-Arithmetic (MBA) и решение 64-битных SMT-уравнений (Z3 Solver):
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py mba "(x ^ y) + 2 * (x & y)"
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py smt "(x ^ 0xdeadbeef) == 0x1337c0de"

# 5. Компиляция C/C++ в Linux ELF64 или кросс-компиляция в Windows PE64 (.exe/.dll) с мгновенным реверс-триажем:
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py compile linux /path/to/code.c
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py compile windows /path/to/loader.c

# 6. APT Static Telemetry & Sliding-Window Entropy Profiler (256B Shannon Entropy, Kolmogorov zlib ratio, Imphash, direct syscall opcodes):
python3 /home/nanobot/.nanobot/workspace/skills/elf-reverser/scripts/re_workbench.py profile /path/to/binary_or_hex
```
