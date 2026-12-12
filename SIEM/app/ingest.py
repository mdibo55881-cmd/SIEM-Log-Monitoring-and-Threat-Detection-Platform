"""Receive logs (UDP/TCP syslog and Windows JSON) and push them through the pipeline."""
import asyncio
import json
import logging
import urllib.parse
import urllib.request

from . import config, parsers

log = logging.getLogger("siem")
MAX_LINE = 16 * 1024


def send_telegram(alert):
    url = f"https://api.telegram.org/bot{config.TELEGRAM_TOKEN}/sendMessage"
    text = f"[{alert['severity']}] {alert['rule_id']} {alert['title']}\n{alert['description']}"
    data = urllib.parse.urlencode({"chat_id": config.TELEGRAM_CHAT_ID, "text": text}).encode()
    try:
        urllib.request.urlopen(url, data=data, timeout=10).close()
    except Exception as exc:  # never log the URL, it contains the token
        log.warning("Telegram notification failed: %s", type(exc).__name__)


class Pipeline:
    """parse -> store -> correlate -> store alert -> broadcast"""

    def __init__(self, db, engine, broadcast=None):
        self.db, self.engine, self.broadcast = db, engine, broadcast
        self.tasks = set()

    def _spawn(self, coro):
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def handle(self, event):
        event["id"] = self.db.add_event(event)
        alerts = self.engine.process(event)
        for alert in alerts:
            alert["id"] = self.db.add_alert(alert)
            if alert["severity"] == "CRITICAL" and config.TELEGRAM_TOKEN:
                self._spawn(asyncio.to_thread(send_telegram, alert))
        if self.broadcast:
            await self.broadcast({"type": "event", "data": event})
            for alert in alerts:
                await self.broadcast({"type": "alert", "data": alert})
        return alerts

    async def worker(self, queue):
        while True:
            line, ip = await queue.get()
            try:
                for event in parsers.parse_syslog(line, ip):
                    await self.handle(event)
            except Exception:
                log.exception("Could not process line from %s", ip)
            finally:
                queue.task_done()


def _enqueue(queue, data, ip):
    try:
        queue.put_nowait((data[:MAX_LINE].decode("utf-8", "replace"), ip))
    except asyncio.QueueFull:
        log.warning("Queue full, dropping a message from %s", ip)


class SyslogUDP(asyncio.DatagramProtocol):
    def __init__(self, queue):
        self.queue = queue

    def datagram_received(self, data, addr):
        _enqueue(self.queue, data, addr[0])


async def start_syslog(queue):
    """Start both listeners. Returns a function that closes them."""
    async def on_tcp(reader, writer):
        ip = writer.get_extra_info("peername")[0]
        try:
            while line := await reader.readline():  # rsyslog sends one message per line
                _enqueue(queue, line, ip)
        except (ValueError, ConnectionError):
            log.warning("TCP syslog connection from %s dropped", ip)
        finally:
            writer.close()

    loop = asyncio.get_running_loop()
    udp, _ = await loop.create_datagram_endpoint(
        lambda: SyslogUDP(queue), local_addr=(config.SYSLOG_HOST, config.SYSLOG_PORT))
    tcp = await asyncio.start_server(on_tcp, config.SYSLOG_HOST, config.SYSLOG_PORT, limit=MAX_LINE)
    log.info("Syslog listening on %s:%s (UDP and TCP)", config.SYSLOG_HOST, config.SYSLOG_PORT)

    def close():
        udp.close()
        tcp.close()
    return close
