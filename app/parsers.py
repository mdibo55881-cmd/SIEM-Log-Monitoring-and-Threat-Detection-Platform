"""Turn raw Linux syslog lines and Windows JSON events into one common shape:
ts (UTC ISO), host, source, event_type, user, src_ip, message, raw
"""
import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote

from .reasons import rule_name

PRI = re.compile(r"^<\d{1,3}>")
# RFC 3164: "Nov 30 18:00:00 host prog[1]: msg"  (also accepts an ISO timestamp)
RFC3164 = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s[\d:]{8}|\d{4}-\d\d-\d\dT\S+)\s+"
    r"(?P<host>\S+)\s+(?P<prog>[^\s:\[]+)(?:\[\d+\])?:\s?(?P<msg>.*)$", re.S)
# pfSense default (BSD) format has no hostname: "Dec  1 08:00:00 filterlog[1]: msg"
NO_HOST = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s[\d:]{8})\s+"
    r"(?P<prog>[A-Za-z][\w./-]*)(?:\[\d+\])?:\s?(?P<msg>.*)$", re.S)
# RFC 5424: "1 2026-11-30T16:00:00Z host app pid msgid - msg"
RFC5424 = re.compile(
    r"^1\s(?P<ts>\S+)\s(?P<host>\S+)\s(?P<prog>\S+)\s\S+\s\S+\s(?:-|(?:\[.*?\])+)\s?(?P<msg>.*)$", re.S)
REPEATED = re.compile(r"^message repeated (\d+) times: \[\s*(.*?)\s*\]$", re.S)

IP = r"(?P<src_ip>[0-9a-fA-F:.]+)"
# (program, regex, event_type). To support a new log source, add one line here.
RULES = [
    ("sshd", re.compile(rf"^Failed \S+ for (?:invalid user )?(?P<user>\S+) from {IP}"), "auth_failure"),
    ("sshd", re.compile(rf"^Accepted \S+ for (?P<user>\S+) from {IP}"), "auth_success"),
    ("sudo", re.compile(r"pam_unix\(sudo:auth\): authentication failure;.*\suser=(?P<user>\S+)"), "sudo_failure"),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : \d+ incorrect password attempt"), "sudo_failure"),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : .*user NOT in sudoers"), "sudo_failure"),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : .*COMMAND="), "sudo_success"),
    ("su", re.compile(r"^FAILED SU \(to \S+\) (?P<user>\S+)"), "sudo_failure"),
    # pfSense web GUI: matched by message (any program name), None marks it as a firewall source
    (None, re.compile(rf"^/\S+\.php: .*?[Aa]uthentication error for user '(?P<user>[^']+)' from:? {IP}"), "auth_failure"),
    (None, re.compile(rf"^/\S+\.php: .*?Successful login for user '(?P<user>[^']+)' from:? {IP}"), "auth_success"),
    ("useradd", re.compile(r"^new user: name=(?P<user>[^,\s]+)"), "user_created"),
    ("usermod", re.compile(r"^add '(?P<user>[^']+)' to group '(?:sudo|root|admin|wheel)'"), "admin_group_add"),
    ("gpasswd", re.compile(r"user (?P<user>\S+) added by \S+ to group (?:sudo|root|admin|wheel)\b"), "admin_group_add"),
]

# nginx / apache "combined" access log
ACCESS = re.compile(
    r'^(?P<src_ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[[^\]]+\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3})')
WEB_ATTACK = re.compile(r"(\.\./|/etc/passwd|union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|<script)", re.I)

# Windows Security event ID -> event_type
WINDOWS_IDS = {4625: "auth_failure", 4624: "auth_success", 4672: "special_privilege",
               4720: "user_created", 4732: "admin_group_add", 1102: "log_cleared"}


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def to_utc(value):
    """Accept ISO timestamps that carry a time zone; otherwise use the receive time."""
    try:
        text = str(value).replace("Z", "+00:00")
        text = re.sub(r"(\.\d{6})\d+", r"\1", text)  # PowerShell sends 7 decimals
        dt = datetime.fromisoformat(text)
        if dt.tzinfo:
            return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    except ValueError:
        pass
    return now_iso()


def _event(**kw):
    base = dict(ts=now_iso(), host="unknown", source="linux", event_type="other",
                user=None, src_ip=None, message="", raw="")
    base.update(kw)
    return base


SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC",
            139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
            3389: "RDP", 5900: "VNC", 8080: "HTTP-Alt"}
FILTER_CSV = re.compile(r"\d+,[^,\s]*,[^,\s]*,\d+,[^,\s]+,[^,\s]+,(?:block|pass|reject),.*$")


def explain(tracker, action, direction, proto, dport, match):
    """Why did the firewall block or allow this packet?"""
    name = rule_name(tracker) or f"قاعدة رقم {tracker} (لسه مالهاش اسم)"
    verdict = "مسموح" if action == "pass" else "مرفوض"
    way = "داخل" if direction == "in" else "خارج"
    target = proto.upper()
    if dport is not None:
        target += f" بورت {dport}" + (f" ({SERVICES[dport]})" if dport in SERVICES else "")
    extra = "" if match == "match" else f" | سبب النظام: {match}"
    return f"{verdict} بقاعدة: {name} | اتصال {way} {target}{extra}"


def firewall_reason(raw):
    """Reason for a stored raw log line, or None if it is not a firewall packet log."""
    found = FILTER_CSV.search(raw or "") if "filterlog" in (raw or "") else None
    fields = parse_filterlog(found[0]) if found else None
    return fields["reason"] if fields else None


def parse_filterlog(msg):
    """pfSense firewall CSV (see Netgate "Raw Filter Log Format"). Returns fields or None."""
    f = msg.split(",")
    try:
        iface, action, direction, version = f[4], f[6], f[7], f[8]
        if version == "4":
            proto, src, dst, ports = f[16], f[18], f[19], 20
        elif version == "6":
            proto, src, dst, ports = f[12], f[15], f[16], 17
        else:
            return None
    except IndexError:
        return None
    proto = proto.lower()
    sport = dport = None
    if proto in ("tcp", "udp") and len(f) > ports + 1 and f[ports + 1].isdigit():
        sport, dport = f[ports], int(f[ports + 1])
    text = f"{action} {direction} {iface} {proto} {src}"
    text += f":{sport} -> {dst}:{dport}" if dport is not None else f" -> {dst}"
    return dict(source="firewall", event_type="firewall_block" if action == "block" else "firewall_pass",
                src_ip=src, dst_port=dport, message=text,
                reason=explain(f[3], action, direction, proto, dport, f[5]))


SYSTEM_NOISE = re.compile(r"^(systemd.*|rsyslogd|imuxsock|dbus.*|cron|snapd|networkd.*|wsl.*|init|kernel|"
                          r"unattended-upgr.*|apt.*|dpkg|polkitd|udisksd|multipathd|chronyd|ntpd)$", re.I)
SYSTEM_MSG = re.compile(r"wsl-pro|ubuntu pro|pam_unix\(\S+:session\)|rsyslog|\bsystemd\b|origin software=", re.I)


def parse_syslog(line, sender_ip=None):
    """Return a list of events (a 'message repeated N times' line yields N events)."""
    raw = line.strip().strip("\x00")
    if not raw:
        return []
    body = PRI.sub("", raw)
    m = RFC5424.match(body) or NO_HOST.match(body) or RFC3164.match(body)
    if not m:
        return [_event(host=sender_ip or "unknown", message=body, raw=raw)]
    host = m.groupdict().get("host") or sender_ip or "unknown"
    ts, prog, msg = to_utc(m["ts"]), m["prog"], m["msg"].strip()
    count = 1
    rep = REPEATED.match(msg)
    if rep:
        count, msg = min(int(rep[1]), 100), rep[2]

    fields = dict(ts=ts, host=host, message=msg, raw=raw)
    if prog == "filterlog":
        fields.update(parse_filterlog(msg) or {})
    elif prog.startswith(("nginx", "apache")):
        a = ACCESS.match(msg)
        if a:
            if WEB_ATTACK.search(unquote(a["path"].replace("+", " "))):
                kind = "web_attack"
            elif a["status"].startswith("4"):
                kind = "web_error"
            else:
                kind = "web_request"
            fields.update(source="web", event_type=kind, src_ip=a["src_ip"],
                          user=None if a["user"] == "-" else a["user"])
    else:
        name = prog.rsplit("/", 1)[-1].replace("sshd-session", "sshd")
        for rule_prog, regex, kind in RULES:
            found = rule_prog in (None, name) and regex.search(msg)
            if found:
                fields.update(event_type=kind, **found.groupdict())
                if rule_prog is None:
                    fields["source"] = "firewall"
                break
        else:
            if SYSTEM_NOISE.search(name) or SYSTEM_MSG.search(msg):
                fields["event_type"] = "system"  # routine OS / WSL / rsyslog chatter, not a security event
    return [_event(**fields) for _ in range(count)]


def _clean(value):
    value = str(value or "").strip()
    return None if value in ("", "-") else value


def parse_windows(data):
    """data is one JSON object sent by agent/windows_agent.ps1."""
    try:
        event_id = int(data.get("event_id"))
    except (TypeError, ValueError):
        event_id = 0
    kind = WINDOWS_IDS.get(event_id, "other")
    user = _clean(data.get("user"))
    return _event(
        ts=to_utc(data.get("time")), host=_clean(data.get("host")) or "windows", source="windows",
        event_type=kind, user=user.lower() if user else None, src_ip=_clean(data.get("ip")),
        message=str(data.get("message") or f"Windows event {event_id}")[:500],
        raw=json.dumps(data, ensure_ascii=False)[:4000])
