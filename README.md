# chop — proxy profiler + attacker, telegram-controlled

## Required GitHub Secrets
- `BOT_TOKEN` — telegram bot token (regenerate it, yours is exposed)
- `FERNET_KEY` — generate: `python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

## Admins (hardcoded in src/config.py)
- 6963965798
- 7397663362

## Workflows
- `scrape.yml` — cron every 6h, profiles proxies, commits encrypted stock
- `bot.yml` — cron every 5h50m, runs the telegram bot, attacks live inside

## Bot commands
- `/menu` — dashboard
- `/scrape` — run profiler now (in-process)
- `/attack` — start attack flow
- `/stop` — stop current attack
- `/status` — live stats
- `/proxies` — proxy stock breakdown
- `/admins` — list admins

## Note
- Attack state persists; if bot restarts mid-attack, it resumes automatically on next `/start` if `state.enc` shows running.
- GitHub Actions hard limit: 6h per job. Bot workflow runs 5h50m, then GH cron restarts it.
