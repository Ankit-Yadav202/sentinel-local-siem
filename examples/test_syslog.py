"""Send one UDP and one TCP RFC5424 syslog event to local opt-in listeners."""
import socket

HOST = "127.0.0.1"
UDP_PORT = 5514
TCP_PORT = 5515
MESSAGE = "<34>1 2026-10-08T10:00:00Z test-host sshd 123 ID47 - SIEM test event"

try:
    with socket.create_connection((HOST, TCP_PORT), timeout=3) as tcp:
        tcp.sendall((MESSAGE + "\n").encode("utf-8"))
except OSError as exc:
    raise SystemExit(
        "Cannot reach the local TCP syslog listener. Enable syslog_tcp in "
        ".server/ids_realtime_integrated/config.yml, keep host=127.0.0.1 for local "
        "testing, and restart the collector. "
        f"Details: {exc}"
    ) from exc

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.sendto((MESSAGE + "\n").encode("utf-8"), (HOST, UDP_PORT))

print("Sent local TCP and UDP syslog test events.")
