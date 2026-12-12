"""All settings in one place. Every value can be overridden by an environment variable."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = os.getenv("SIEM_DB", str(BASE_DIR / "siem.db"))

# Dashboard / API. Keep 127.0.0.1 unless another machine must reach it.
WEB_HOST = os.getenv("SIEM_WEB_HOST", "127.0.0.1")
WEB_PORT = int(os.getenv("SIEM_WEB_PORT", "8000"))

# Syslog collector. 0.0.0.0 is required so WSL can reach Windows.
SYSLOG_HOST = os.getenv("SIEM_SYSLOG_HOST", "0.0.0.0")
SYSLOG_PORT = int(os.getenv("SIEM_SYSLOG_PORT", "514"))

# Shared secret for POST /api/events (Windows agent and simulator). Change it.
API_KEY = os.getenv("SIEM_API_KEY", "change-me")

# IP lists, comma separated.
IP_ALLOWLIST = {i.strip() for i in os.getenv("SIEM_ALLOWLIST", "").split(",") if i.strip()}
IP_BLOCKLIST = {i.strip() for i in os.getenv("SIEM_BLOCKLIST", "203.0.113.66").split(",") if i.strip()}

# Optional Telegram notification for CRITICAL alerts (leave empty to disable).
TELEGRAM_TOKEN = os.getenv("SIEM_TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("SIEM_TELEGRAM_CHAT_ID", "")

# Detection thresholds (count, window in seconds).
BRUTE_COUNT, BRUTE_WINDOW = 5, 60              # R-001
SUCCESS_AFTER_BRUTE_WINDOW = 120               # R-002
PRIVESC_WINDOW = 300                           # R-003
SPRAY_USERS, SPRAY_WINDOW = 4, 120             # R-004
NEW_ADMIN_WINDOW = 300                         # R-005
SUDO_FAILS, SUDO_WINDOW = 1, 120               # R-006
WEB_ERRORS, WEB_WINDOW = 10, 60                # R-008
SCAN_PORTS, SCAN_WINDOW = 10, 60               # R-011 (distinct blocked ports)
OFFHOURS_START, OFFHOURS_END = int(os.getenv("SIEM_WORK_START", "8")), int(os.getenv("SIEM_WORK_END", "18"))  # R-012, local hours
FLOOD_COUNT, FLOOD_WINDOW = 200, 60            # R-013 (events from one host)
ALERT_COOLDOWN = 120                           # do not repeat the same alert within this time

# Time zone used for working hours (R-012). Empty = this computer's own time zone, e.g. "Africa/Cairo".
LOCAL_TZ = os.getenv("SIEM_LOCAL_TZ", "")

# Events older than this many days are deleted (alerts are kept). 0 = keep everything.
RETENTION_DAYS = int(os.getenv("SIEM_RETENTION_DAYS", "7"))
