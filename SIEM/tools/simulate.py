"""Attack simulator: runs each scenario, checks the expected alert, writes report.md.
Run the server first, then:  python tools/simulate.py
Uses fake events and documentation IP ranges only; it attacks nothing.
"""
import argparse
import json
import random
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from syslog_sender import send  # noqa: E402
from app import config  # noqa: E402


def scenarios():
    """name -> (expected rule, list of steps). A step is ('syslog', program, msg) or ('win', dict)."""
    n = random.randint(1000, 9999)
    ip = lambda: f"198.51.100.{random.randint(1, 254)}"
    fail = lambda u, a: ("syslog", "sshd", f"Failed password for {u} from {a} port 51000 ssh2")
    a1, a2, a3, a4 = ip(), ip(), ip(), ip()
    victim, backdoor, dev = f"victim{n}", f"backdoor{n}", f"dev{n}"
    win = lambda i, u: ("win", {"event_id": i, "host": "WIN-LAB", "user": u, "ip": "-",
                                "time": datetime.now(timezone.utc).isoformat()})
    web = lambda a, path, code: ("syslog", "nginx",
                                 f'{a} - - [30/Nov/2026:18:00:00 +0200] "GET {path} HTTP/1.1" {code} 12')
    night = datetime.now().astimezone().replace(hour=3, minute=15, second=0, microsecond=0)
    flood_host = f"FLOOD-{n}"
    scanner = ip()
    blocked = lambda port: ("syslog", "filterlog",
                            f"5,,,1000000103,em0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,"
                            f"{scanner},192.0.2.10,51000,{port},0,S,1,,64240,,")
    return {
        "Brute force": ("R-001", [fail(f"admin{n}", a1)] * 5),
        "Logon after brute force": ("R-002", [fail(victim, a2)] * 5 + [
            ("syslog", "sshd", f"Accepted password for {victim} from {a2} port 51001 ssh2")]),
        "Privilege escalation": ("R-003", [
            ("syslog", "sudo", f"  {victim} : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash")]),
        "Password spraying": ("R-004", [fail(f"user{n}{i}", a3) for i in range(4)]),
        "New admin account": ("R-005", [win(4720, backdoor), win(4732, backdoor)]),
        "sudo fail then success": ("R-006", [
            ("syslog", "sudo", f"pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/0 ruser={dev} rhost=  user={dev}"),
            ("syslog", "sudo", f"  {dev} : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")]),
        "Log cleared": ("R-007", [("win", {"event_id": 1102, "host": f"WIN-LAB-{n}", "user": "attacker",
                                           "time": datetime.now(timezone.utc).isoformat()})]),
        "Web scanning": ("R-008", [web(a4, f"/hidden{i}", 404) for i in range(10)]),
        "Web attack": ("R-010", [web(ip(), "/index.php?file=../../etc/passwd", 200)]),
        "Logon at 03:15 (off hours)": ("R-012", [("win", {"event_id": 4624, "host": "WIN-LAB", "user": f"night{n}",
                                                         "ip": "-", "time": night.astimezone(timezone.utc).isoformat()})]),
        "Log flood (210 events)": ("R-013", [("win", [{"event_id": 4688, "host": flood_host, "user": "svc",
                                                        "time": datetime.now(timezone.utc).isoformat()}] * 210)]),
        "Port scan (pfSense)": ("R-011", [blocked(port) for port in range(20, 31)]),
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--api", default=f"http://127.0.0.1:{config.WEB_PORT}")
    p.add_argument("--syslog-port", type=int, default=config.SYSLOG_PORT)
    args = p.parse_args()

    def call(path, data=None):
        req = urllib.request.Request(args.api + path, data=json.dumps(data).encode() if data else None,
                                     headers={"X-API-Key": config.API_KEY, "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)

    results = []
    for name, (rule, steps) in scenarios().items():
        before = max((a["id"] for a in call("/api/alerts?limit=1")), default=0)
        start = time.time()
        for step in steps:
            if step[0] == "syslog":
                lab = "pfsense-lab" if step[1] == "filterlog" else "ubuntu-lab"
                send(step[2], step[1], port=args.syslog_port, tcp=True, hostname=lab)
            else:
                call("/api/events", step[1])
            time.sleep(0.05)
        found = False
        while not found and time.time() - start < 8:
            found = any(a["rule_id"] == rule for a in call(f"/api/alerts?after_id={before}"))
            if not found:
                time.sleep(0.2)
        results.append((name, rule, "PASS" if found else "FAIL", f"{time.time() - start:.1f}s"))
        print(f"{results[-1][2]}  {rule}  {name}")

    lines = ["# Simulation results", "", f"Date (UTC): {datetime.now(timezone.utc):%Y-%m-%d %H:%M}", "",
             "| Scenario | Rule | Result | Time |", "|---|---|---|---|"]
    lines += [f"| {' | '.join(r)} |" for r in results]
    Path("report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Saved report.md")
    sys.exit(0 if all(r[2] == "PASS" for r in results) else 1)


if __name__ == "__main__":
    main()
