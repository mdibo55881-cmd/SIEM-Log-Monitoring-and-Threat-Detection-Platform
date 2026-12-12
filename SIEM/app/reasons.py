"""Human readable names for pfSense firewall rules, looked up by the tracker ID in each log line."""
import json

from . import config

RULES_FILE = config.BASE_DIR / "firewall_rules.json"  # your own rules: tools/name_rule.py

BUILT_IN = {
    "1000000101": "حظر عناوين link-local (169.254.0.0/16)",
    "1000000102": "حظر عناوين link-local (169.254.0.0/16)",
    "1000000103": "الرفض الافتراضي IPv4: مفيش قاعدة بتسمح بالاتصال",
    "1000000104": "الرفض الافتراضي IPv4 للخارج",
    "1000000105": "الرفض الافتراضي IPv6: مفيش قاعدة بتسمح بالاتصال",
    "1000000106": "الرفض الافتراضي IPv6 للخارج",
    "1000000114": "حظر ترافيك من بورت 0",
    "1000000115": "حظر ترافيك إلى بورت 0",
    "1000000116": "حظر ترافيك من بورت 0",
    "1000000117": "حظر ترافيك إلى بورت 0",
    "1000000301": "حظر sshguard بعد محاولات دخول فاشلة (SSH)",
    "1000000351": "حظر واجهة الإدارة بعد محاولات دخول فاشلة",
    "1000000400": "جدول virusprot: تجاوز حد الاتصالات",
    "11001": "حظر عناوين bogon (غير مخصصة) على WAN",
    "11002": "حظر عناوين bogon (غير مخصصة) على WAN",
    "12001": "حظر الشبكات الخاصة على WAN (10.0.0.0/8)",
    "12002": "حظر عناوين loopback على WAN (127.0.0.0/8)",
    "12003": "حظر الشبكات الخاصة على WAN (172.16.0.0/12)",
    "12004": "حظر الشبكات الخاصة على WAN (192.168.0.0/16)",
    "12005": "حظر شبكات IPv6 الخاصة على WAN",
}

_cache = (None, {})


def custom_rules():
    """Re-read the file only when it changes, so no server restart is needed."""
    global _cache
    try:
        stamp = RULES_FILE.stat().st_mtime_ns
        if stamp != _cache[0]:
            data = json.loads(RULES_FILE.read_text(encoding="utf-8-sig"))
            _cache = (stamp, {str(k): str(v) for k, v in data.items()})
    except (OSError, ValueError, AttributeError):
        return {}
    return _cache[1]


def rule_name(tracker):
    return custom_rules().get(tracker) or BUILT_IN.get(tracker)
