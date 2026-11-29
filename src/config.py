import os

ADMIN_IDS = {6963965798, 7397663362}
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
FERNET_KEY = os.getenv("FERNET_KEY", "").strip()

STOCK_PATH = "data/proxies.enc"
BASE_PROXIES_PATH = "data/base_proxies.txt"
STATE_PATH = "data/state.enc"
LOG_PATH = "data/bot.log"

PROXY_TIMEOUT = 12.0
PER_PROXY_LIMIT = 30
COOLDOWN_SECONDS = 60.0
MAX_FAIL_STREAK = 4
