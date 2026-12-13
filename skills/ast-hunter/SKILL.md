---
name: ast-hunter
description: Кастомный мульти-языковой AST-парсер и охотник за 0-day уязвимостями на базе Tree-sitter (C, C++, Rust, Python, Go, JS). Строит синтаксическое дерево (CST/AST), находит внутрипроцедурные UAF, Double-Free, разыменование непроверенных указателей (bpf_map_lookup_elem/malloc/kmalloc), переполнения при аллокации и разбирает Rust unsafe-блоки.
---

# Beyond Grep: Custom Tree-sitter AST Parser & 0-Day Hunter (`ast-hunter` / команда `/ast`)

Этот скилл реализует методологию статьи оператора *"Beyond Grep: Writing Custom AST Parsers for Automated 0-Day Vulnerability Hunting"* и предназначен для структурного анализа исходного кода и создания кастомных AST-инструментов под индивидуальные задачи.

## 1. Готовый мульти-языковой AST 0-Day анализатор (`ast_hunter.py` / команда `/ast`)

Запускай через `exec` или кнопкой `/ast` в Telegram (0 токенов):
```bash
# 1. Структурный AST-скан файла, директории или инлайн-кода на 0-day паттерны (UAF, Double-Free, Unchecked Lookup, Alloc Overflow, Rust unsafe):
python3 /home/nanobot/.nanobot/workspace/skills/ast-hunter/scripts/ast_hunter.py scan /path/to/code_or_dir

# 2. Дамп синтаксического дерева (CST/AST) файла или сниппета кода:
python3 /home/nanobot/.nanobot/workspace/skills/ast-hunter/scripts/ast_hunter.py dump /path/to/file.c

# 3. Структурный запрос по типу узла AST (например, function_definition, call_expression, unsafe_block, struct_specifier):
python3 /home/nanobot/.nanobot/workspace/skills/ast-hunter/scripts/ast_hunter.py query unsafe_block /path/to/file.rs
```

## 2. Написание кастомных AST-парсеров и индивидуальных решений под задачу оператора

Внутри твоего контейнера установлены нативные биндинги **`tree-sitter 0.26`** и грамматики:
- `tree_sitter_c`, `tree_sitter_cpp`, `tree_sitter_rust`, `tree_sitter_python`, `tree_sitter_go`, `tree_sitter_javascript`.

Когда оператор просит написать **кастомный AST-парсер, трансформер кода, деобфускатор или индивидуальное решение под конкретный таргет**:
1. Используй `tree_sitter.Parser(ts.Language(tsc.language()))` (или соответствующий язык) для построения точного синтаксического дерева без костылей на регулярках.
2. Комбинируй обход AST с графами потока управления (`networkx`) и доказательством достижимости путей через `z3-solver`!
