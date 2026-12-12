"""Send one syslog line.  Example:
python tools/syslog_sender.py "Failed password for root from 10.0.0.5 port 22 ssh2"
"""
import argparse
import socket
import time


def send(message, program="sshd", host="127.0.0.1", port=514, tcp=False, hostname="ubuntu-lab"):
    now = time.localtime()
    stamp = time.strftime("%b ", now) + f"{now.tm_mday:2d} " + time.strftime("%H:%M:%S", now)
    data = f"<38>{stamp} {hostname} {program}[1000]: {message}".encode()
    if tcp:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(data + b"\n")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(data, (host, port))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("message")
    p.add_argument("--program", default="sshd")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=514)
    p.add_argument("--tcp", action="store_true")
    a = p.parse_args()
    send(a.message, a.program, a.host, a.port, a.tcp)
    print("sent")
