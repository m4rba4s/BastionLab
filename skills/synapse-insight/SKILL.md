---
name: synapse-insight
description: Когнитивный движок озарений и ассоциативной памяти на базе Redis («Synapse Insight Engine», слэш-команда /insight): Streams событий, SINTER пересечение проектов с платными баунти/вакансиями, Swanson ABC Serendipity по графу знаний NetworkX, функциональная динамика 4 эмоций с экспоненциальным распадом и трёхуровневая воронка L0 -> L1 -> L2 без сжигания токенов.
---

# Synapse Insight & Serendipity Engine (`synapse-insight` / `/insight`)

Оперативный когнитивный слой Дженни на базе изолированного `synapse-redis` (`botz-synapse-ipc`) + семантического графа `NetworkX`.

## Команды
```bash
# 1. Полная сводка когнитивного ядра (Redis Streams, 4 эмоции с e^(-λt), Behavioral ZSET, топ гипотезы — 0 токенов):
python3 /home/nanobot/.nanobot/workspace/skills/synapse-insight/scripts/insight_engine.py status

# 2. Собрать свежие события (L0) и найти пересечения SINTER + структурные мосты (L1) — 0 токенов:
python3 /home/nanobot/.nanobot/workspace/skills/synapse-insight/scripts/insight_engine.py scan

# 3. Режим случайных открытий (Serendipity — Swanson's ABC мосты между далёкими кластерами знаний, 0 токенов):
python3 /home/nanobot/.nanobot/workspace/skills/synapse-insight/scripts/insight_engine.py serendipity

# 4. Глубокий L2-синтез и валидация ТОЛЬКО для гипотез со score >= 0.72 (запись лучших в research/INSIGHTS.md):
python3 /home/nanobot/.nanobot/workspace/skills/synapse-insight/scripts/insight_engine.py deep
```
