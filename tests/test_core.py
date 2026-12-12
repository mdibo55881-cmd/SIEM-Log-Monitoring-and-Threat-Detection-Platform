"""Run:  python -m unittest discover tests -v   (needs no extra packages)"""
import asyncio
import unittest

from app import config, parsers
from app.correlation import CorrelationEngine
from app.db import Database
from app.ingest import Pipeline


def linux(msg, prog="sshd", sec=0):
    return parsers.parse_syslog(f"<38>1 2026-11-30T16:{sec // 60:02d}:{sec % 60:02d}Z lab {prog} 1 - - {msg}")


FAIL = "Failed password for bob from 10.0.0.5 port 1 ssh2"
OK = "Accepted password for bob from 10.0.0.5 port 1 ssh2"


class Tests(unittest.TestCase):
    def setUp(self):
        self._tz, config.LOCAL_TZ = config.LOCAL_TZ, "UTC"  # make working-hours tests independent of this computer

    def tearDown(self):
        config.LOCAL_TZ = self._tz

    def run_events(self, events):
        engine = CorrelationEngine()
        return [a["rule_id"] for e in events for a in engine.process(e)]

    def test_parse_traditional(self):
        e = parsers.parse_syslog("<38>Nov 30 18:00:00 lab sshd[9]: Failed password for invalid user x from 1.2.3.4 port 5 ssh2")[0]
        self.assertEqual((e["event_type"], e["user"], e["src_ip"], e["host"]), ("auth_failure", "x", "1.2.3.4", "lab"))

    def test_repeated_message(self):
        self.assertEqual(len(linux(f"message repeated 4 times: [ {FAIL}]")), 4)

    def test_windows(self):
        e = parsers.parse_windows({"event_id": 4625, "user": "Ali", "ip": "-", "time": "2026-11-30T16:00:00.1234567Z"})
        self.assertEqual((e["event_type"], e["user"], e["src_ip"]), ("auth_failure", "ali", None))
        self.assertTrue(e["ts"].startswith("2026-11-30T16:00:00"))

    def test_brute_chain(self):
        events = [x for i in range(5) for x in linux(FAIL, sec=i)]
        events += linux(OK, sec=10) + linux("  bob : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh", "sudo", 20)
        self.assertEqual(self.run_events(events), ["R-001", "R-002", "R-003"])

    def test_slow_failures_are_ignored(self):
        self.assertEqual(self.run_events([x for i in range(5) for x in linux(FAIL, sec=i * 30)]), [])

    def test_normal_logon_is_quiet(self):
        self.assertEqual(self.run_events(linux(OK)), [])

    def test_sudo_fail_then_success(self):
        events = linux("  amy : 1 incorrect password attempt ; TTY=pts/0 ; COMMAND=/bin/ls", "sudo", 0)
        events += linux("  amy : TTY=pts/0 ; USER=root ; COMMAND=/bin/ls", "sudo", 5)
        self.assertEqual(self.run_events(events), ["R-006"])

    def test_web_attack_encoded(self):
        events = linux('9.9.9.9 - - [x] "GET /?q=1+UNION+SELECT+2 HTTP/1.1" 200 1', "nginx")
        self.assertEqual(self.run_events(events), ["R-010"])

    def test_pfsense_formats(self):
        v4 = "5,,,100,em0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,203.0.113.5,192.0.2.10,51000,22,0,S,1,,64240,,"
        v6 = "5,,,100,em0,match,block,in,6,0x00,0x0,64,UDP,17,60,2001:db8::1,2001:db8::2,5000,53,12"
        for line, ip, port in ((v4, "203.0.113.5", 22), (v6, "2001:db8::1", 53)):
            for head in ("<134>Dec  1 08:00:00 filterlog[12]: ",
                         "<134>1 2026-12-01T08:00:00.123456+02:00 pfSense.lab filterlog 12 - - "):
                e = parsers.parse_syslog(head + line, "192.0.2.1")[0]
                self.assertEqual((e["source"], e["event_type"], e["src_ip"], e["dst_port"]),
                                 ("firewall", "firewall_block", ip, port))
        self.assertEqual(parsers.parse_syslog("<134>Dec  1 08:00:00 filterlog[1]: " + v4, "192.0.2.1")[0]["host"],
                         "192.0.2.1")

    def test_port_scan(self):
        def block(port, ip="9.9.9.9"):
            csv = f"5,,,1,em0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,{ip},192.0.2.10,5000,{port},0,S"
            return linux(csv, "filterlog", 1)[0]
        self.assertEqual(self.run_events([block(p) for p in range(1, 11)]), ["R-011"])
        self.assertEqual(self.run_events([block(443) for _ in range(30)]), [])

    def test_pfsense_login_failure(self):
        for prog in ("php-fpm[5]", "php[5]", "php-fpm"):
            events = [parsers.parse_syslog(f"<37>Dec  1 08:00:00 {prog}: /index.php: webConfigurator authentication "
                                           "error for user 'admin' from: 192.0.2.7", "192.0.2.1")[0] for _ in range(5)]
            e = events[0]
            self.assertEqual((e["source"], e["event_type"], e["user"], e["src_ip"]),
                             ("firewall", "auth_failure", "admin", "192.0.2.7"))
            self.assertEqual(self.run_events(events), ["R-001"])

    def test_block_reason(self):
        def line(tracker):
            return (f"<134>Dec  1 08:00:00 filterlog[1]: 5,,,{tracker},em0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,"
                    "192.0.2.5,192.0.2.10,5000,22,0,S")
        e = parsers.parse_syslog(line(1000000103), "192.0.2.1")[0]
        self.assertIn("الرفض الافتراضي", e["reason"])
        self.assertIn("22 (SSH)", e["reason"])
        self.assertIn("999", parsers.parse_syslog(line(999), "192.0.2.1")[0]["reason"])
        db = Database(":memory:")
        db.add_event(e)
        db.add_event(linux(FAIL)[0])
        self.assertEqual([r["reason"] for r in db.events()], [None, e["reason"]])

    def test_off_hours_logon(self):
        def ok(hour, user="bob"):
            return parsers.parse_syslog(f"<38>1 2026-11-30T{hour:02d}:15:00Z lab sshd 1 - - "
                                        f"Accepted password for {user} from 10.0.0.5 port 1 ssh2")
        self.assertEqual(self.run_events(ok(3)), ["R-012"])
        self.assertEqual(self.run_events(ok(8)), [])      # 08:00 is inside working hours
        self.assertEqual(self.run_events(ok(18)), ["R-012"])  # 18:00 is already outside
        self.assertEqual(self.run_events(ok(3, "system")), [])  # service accounts are ignored
        config.LOCAL_TZ = "Africa/Cairo"                    # 01:15Z is 03:15 in Cairo (UTC+2)
        self.assertEqual(self.run_events(ok(1)), ["R-012"])
        self.assertEqual(self.run_events(ok(7)), [])        # 09:15 Cairo time

    def test_system_noise_is_not_other(self):
        def kind(line):
            return parsers.parse_syslog(line)[0]["event_type"]
        self.assertEqual(kind("<30>Dec  5 18:08:28 lab systemd[1]: wsl-pro.service: Deactivated successfully."), "system")
        self.assertEqual(kind("<30>Dec  5 18:08:28 lab wsl-pro-service[9]: could not connect to Windows Agent"), "system")
        self.assertEqual(kind("<46>Dec  5 18:08:28 lab rsyslogd: [origin software=\"rsyslogd\" swVersion=\"8\"] start"), "system")
        self.assertEqual(kind("<86>Dec  5 18:08:28 lab sudo: pam_unix(sudo:session): session closed for user root"), "system")
        self.assertEqual(kind("<38>Dec  5 18:08:28 lab sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2"), "auth_failure")
        self.assertEqual(kind("<38>Dec  5 18:08:28 lab myapp[1]: something unknown"), "other")  # unknown stays visible

    def test_log_flood(self):
        def burst(n, host="busy"):
            return [parsers.parse_windows({"event_id": 4688, "host": host, "time": "2026-11-30T12:00:00Z"})
                    for _ in range(n)]
        self.assertEqual(self.run_events(burst(199)), [])
        self.assertEqual(self.run_events(burst(210)), ["R-013"])  # one alert, then cooldown
        self.assertEqual(self.run_events(burst(120, "a") + burst(120, "b")), [])  # spread over two hosts

    def test_purge_keeps_alerts(self):
        db = Database(":memory:")
        old = dict(linux(FAIL)[0], ts="2020-01-01T00:00:00+00:00")
        db.add_event(old)
        db.add_event(linux(FAIL)[0] | {"ts": parsers.now_iso()})
        db.add_alert(dict(ts=old["ts"], rule_id="R-001", title="t", severity="LOW", host="h", user="u",
                          src_ip=None, description="d"))
        self.assertEqual(db.purge(7), 1)
        self.assertEqual((len(db.events()), len(db.alerts())), (1, 1))
        self.assertEqual(db.purge(0), 0)

    def test_pipeline_stores(self):
        db = Database(":memory:")
        pipe = Pipeline(db, CorrelationEngine())

        async def go():
            for i in range(5):
                await pipe.handle(linux(FAIL, sec=i)[0])
        asyncio.run(go())
        self.assertEqual((len(db.events()), db.alerts()[0]["rule_id"]), (5, "R-001"))
        self.assertEqual(db.stats()["by_severity"], {"MAJOR": 1})


if __name__ == "__main__":
    unittest.main()
