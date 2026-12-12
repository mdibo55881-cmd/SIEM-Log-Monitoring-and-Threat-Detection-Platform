"""Sliding time window detection rules."""
from collections import defaultdict, deque
from datetime import datetime

from . import config

MAX_WINDOW = max(config.BRUTE_WINDOW, config.SUCCESS_AFTER_BRUTE_WINDOW, config.PRIVESC_WINDOW,
                 config.SPRAY_WINDOW, config.NEW_ADMIN_WINDOW, config.SUDO_WINDOW, config.WEB_WINDOW,
                 config.SCAN_WINDOW, config.FLOOD_WINDOW, config.ALERT_COOLDOWN)


SERVICE_USERS = {"system", "local service", "network service", "anonymous logon", "-"}


def local_hour(t):
    """Hour of day (0-23) for a Unix time, in SIEM_LOCAL_TZ or this computer's time zone."""
    if config.LOCAL_TZ:
        try:
            from zoneinfo import ZoneInfo
            return datetime.fromtimestamp(t, ZoneInfo(config.LOCAL_TZ)).hour
        except Exception:  # unknown name or no tzdata installed: fall back to the computer's zone
            pass
    return datetime.fromtimestamp(t).hour


class CorrelationEngine:
    def __init__(self):
        self.windows = defaultdict(deque)  # key -> deque of (time, value)
        self.compromised = {}              # (host, user) -> (time, src_ip)
        self.last_alert = {}               # (rule, key) -> time
        self.seen = 0

    def _add(self, key, t, value, window):
        q = self.windows[key]
        q.append((t, value))
        return self._recent(key, t, window)

    def _recent(self, key, t, window):
        q = self.windows.get(key, ())
        return [v for when, v in q if 0 <= t - when <= window]

    def _cleanup(self, t):
        for key in list(self.windows):
            q = self.windows[key]
            while q and t - q[0][0] > MAX_WINDOW:
                q.popleft()
            if not q:
                del self.windows[key]

    def _alert(self, out, e, t, rule, key, severity, title, description, evidence=()):
        last = self.last_alert.get((rule, key))
        if last is not None and abs(t - last) < config.ALERT_COOLDOWN:
            return
        self.last_alert[(rule, key)] = t
        out.append(dict(ts=e["ts"], rule_id=rule, title=title, severity=severity, host=e["host"],
                        user=e["user"], src_ip=e["src_ip"], description=description,
                        evidence=list(evidence)[-10:] or [e["message"]]))

    def process(self, e):
        """Feed one normalized event, get back a list of new alerts."""
        out = []
        t = datetime.fromisoformat(e["ts"]).timestamp()
        kind, host, user, ip = e["event_type"], e["host"], e["user"], e["src_ip"]
        self.seen += 1
        if self.seen % 500 == 0:
            self._cleanup(t)

        q = self.windows[("flood", host)]  # R-013: any event type counts
        q.append((t, None))
        while q[0][0] < t - config.FLOOD_WINDOW:
            q.popleft()
        if len(q) >= config.FLOOD_COUNT:
            self._alert(out, e, t, "R-013", host, "LOW", "Log flood",
                        f"{len(q)} events from {host} within {config.FLOOD_WINDOW}s")

        if ip and ip in config.IP_ALLOWLIST:
            return out
        if ip and ip in config.IP_BLOCKLIST:
            self._alert(out, e, t, "R-009", ip, "MAJOR", "Blocklisted IP",
                        f"Traffic from blocklisted address {ip}")

        # Failures are grouped by attacking IP, or by account when there is no IP (local logon).
        origin = ip or f"{host}/{user}"

        if kind == "auth_failure":
            fails = self._add(("fail", origin), t, (user, e["message"]), config.BRUTE_WINDOW)
            if len(fails) >= config.BRUTE_COUNT:
                self._alert(out, e, t, "R-001", origin, "MAJOR", "Brute force",
                            f"{len(fails)} failed logons from {origin} within {config.BRUTE_WINDOW}s",
                            [m for _, m in fails])
            sprayed = self._add(("spray", origin), t, user, config.SPRAY_WINDOW)
            users = sorted({u for u in sprayed if u})
            if ip and len(users) >= config.SPRAY_USERS:
                self._alert(out, e, t, "R-004", ip, "MAJOR", "Password spraying",
                            f"{ip} failed against {len(users)} accounts: {', '.join(users[:10])}")

        elif kind == "auth_success":
            hour = local_hour(t)
            if (user and user not in SERVICE_USERS and not user.endswith("$")
                    and not config.OFFHOURS_START <= hour < config.OFFHOURS_END):
                self._alert(out, e, t, "R-012", (host, user), "MEDIUM", "Logon outside working hours",
                            f"'{user}' logged on at {hour:02d}:00 local time "
                            f"(working hours {config.OFFHOURS_START:02d}:00-{config.OFFHOURS_END:02d}:00)")
            fails = self._recent(("fail", origin), t, config.SUCCESS_AFTER_BRUTE_WINDOW)
            if len(fails) >= config.BRUTE_COUNT:
                self.compromised[(host, user)] = (t, ip)
                self._alert(out, e, t, "R-002", (origin, user), "CRITICAL", "Successful logon after brute force",
                            f"'{user}' logged on after {len(fails)} failures from {origin}",
                            [m for _, m in fails] + [e["message"]])

        if kind in ("sudo_success", "special_privilege", "admin_group_add"):
            hit = self.compromised.get((host, user))
            if hit and 0 <= t - hit[0] <= config.PRIVESC_WINDOW:
                self._alert(out, e, t, "R-003", (host, user), "CRITICAL", "Privilege escalation after brute force",
                            f"Compromised account '{user}' used elevated privileges (attacker: {hit[1] or 'local'})")

        if kind == "sudo_failure":
            self._add(("sudo", host, user), t, e["message"], config.SUDO_WINDOW)
        elif kind == "sudo_success":
            fails = self._recent(("sudo", host, user), t, config.SUDO_WINDOW)
            if len(fails) >= config.SUDO_FAILS:
                self._alert(out, e, t, "R-006", (host, user), "MEDIUM", "sudo failure then success",
                            f"'{user}' failed sudo then succeeded within {config.SUDO_WINDOW}s",
                            fails + [e["message"]])

        elif kind == "user_created":
            self._add(("new", host, user), t, e["message"], config.NEW_ADMIN_WINDOW)
        elif kind == "admin_group_add":
            created = self._recent(("new", host, user), t, config.NEW_ADMIN_WINDOW)
            if created:
                self._alert(out, e, t, "R-005", (host, user), "MAJOR", "New account added to admin group",
                            f"'{user}' was created and then given admin rights", created + [e["message"]])

        elif kind == "log_cleared":
            self._alert(out, e, t, "R-007", host, "CRITICAL", "Security log cleared",
                        f"The audit log on {host} was cleared by '{user}'")

        elif kind == "web_attack":
            self._alert(out, e, t, "R-010", ip, "MAJOR", "Web attack pattern",
                        f"Suspicious request from {ip}")

        if kind == "firewall_block" and ip and e.get("dst_port") is not None:
            seen = self._add(("scan", ip), t, e["dst_port"], config.SCAN_WINDOW)
            ports = sorted(set(seen))
            if len(ports) >= config.SCAN_PORTS:
                self._alert(out, e, t, "R-011", ip, "MAJOR", "Port scan",
                            f"{ip} was blocked on {len(ports)} different ports within {config.SCAN_WINDOW}s: "
                            + ", ".join(map(str, ports[:15])))

        if kind in ("web_error", "web_attack"):
            errors = self._add(("web", ip), t, e["message"], config.WEB_WINDOW)
            if len(errors) >= config.WEB_ERRORS:
                self._alert(out, e, t, "R-008", ip, "MEDIUM", "Web scanning",
                            f"{len(errors)} bad requests from {ip} within {config.WEB_WINDOW}s", errors)
        return out
