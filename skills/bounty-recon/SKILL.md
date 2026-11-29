---
name: bounty-recon
description: 100% Пассивная разведка поверхности атаки и поиск Origin IP за CDN/WAF (AlienVault OTX Passive DNS, HackerTarget, crt.sh, утечки SPF/DMARC, Shodan InternetDB, Wayback Machine CDX).
---

# Passive Attack-Surface & Origin-IP Recon (`bounty-recon` | `/recon`)

Этот скилл выполняет **полностью пассивное (Zero-Packet по умолчанию)** картирование поверхности атаки целевого домена и выявление реальных Origin-серверов за Cloudflare/CloudFront/Akamai/Fastly без отправки пакетов на сам периметр.

## Быстрый вызов из Telegram / WebUI (0 токенов):
- `/recon <domain.com>` — 100% пассивный сбор поддоменов (`OTX + HackerTarget + crt.sh`), анализ SPF/DMARC, классификация IP (CDN Edge vs Origin Candidates), обогащение через `Shodan InternetDB` (порты, CPE, CVE) и поиск архивных эндпоинтов в `Wayback Machine CDX`.
- `/recon active <domain.com>` — дополнительно проверяет HTTP-заголовки безопасности и `/.well-known/security.txt`.

## Вызов из CLI / `exec`:
```bash
# 100% пассивный режим (0 пакетов к цели):
python3 /home/nanobot/.nanobot/workspace/skills/bounty-recon/scripts/recon_domain.py example.com

# С лёгкой проверкой HTTP-заголовков и security.txt:
python3 /home/nanobot/.nanobot/workspace/skills/bounty-recon/scripts/recon_domain.py example.com --active-headers
```
