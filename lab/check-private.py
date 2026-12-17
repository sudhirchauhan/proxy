"""Compare private guide files on loopback or verify revocation of the first guide."""
import argparse
import http.client
import re
import secrets
import socket
import ssl
import struct
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("cert", type=Path)
parser.add_argument("guides", nargs="+", type=Path)
parser.add_argument("--watch", action="store_true", help="pause for revoke/rotate in another terminal")
args = parser.parse_args()


def read_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise ValueError("connection closed")
        data.extend(part)
    return data


class Client:
    def __init__(self, path):
        # Never navigate to a URL supplied in a guide or perform bootstrap DNS.
        entry = re.search(r'<code id="value" tabindex="0">([^<]+)</code>', path.read_text())[1]
        self.http = None
        self.path = None
        if re.fullmatch(r"[a-z2-7]{52}\.home\.test", entry):
            self.host = entry
            port = 19530
        elif re.fullmatch(r"https://dns\.home\.test:19443/d/[a-z2-7]{52}/dns-query", entry):
            self.host = "dns.home.test"
            self.path = entry.split(":19443")[1]
            port = 19443
            self.http = http.client.HTTPSConnection(self.host, port, context=context)
        else:
            raise ValueError("bad guide")
        raw = socket.create_connection(("127.0.0.1", port), timeout=4)
        self.conn = context.wrap_socket(raw, server_hostname=self.host)
        if self.http:
            self.http.sock = self.conn
            self.http.auto_open = False

    def query(self, name):
        ident = secrets.randbits(16)
        packet = struct.pack("!6H", ident, 256, 1, 0, 0, 0)
        packet += b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
        packet += struct.pack("!BHH", 0, 1, 1)
        if self.http:
            self.http.request("POST", self.path, packet, {"Content-Type": "application/dns-message"})
            response = self.http.getresponse()
            data = response.read()
            if response.status == 403:
                return "Denied"
            if response.status != 200:
                raise ValueError("transport failure")
        else:
            self.conn.sendall(struct.pack("!H", len(packet)) + packet)
            data = read_exact(self.conn, struct.unpack("!H", read_exact(self.conn, 2))[0])
        got, flags, _, answers, _, _ = struct.unpack("!6H", data[:12])
        if got != ident or not flags & 0x8000:
            raise ValueError("unexpected response")
        code = flags & 15
        if code == 0 and answers:
            return "Allowed"
        if code == 3 and not answers:
            return "Blocked"
        if code == 5 and not self.http:
            return "Denied"
        raise ValueError("inconclusive")


def main():
    clients = [Client(p) for p in args.guides]
    print("Guide   DNS   ads.test   school.test   phishing.test")
    for i, client in enumerate(clients, 1):
        results = [client.query(name) for name in ("ads.test", "school.test", "phishing.test")]
        print(f"{i:<8}{'DoH' if client.http else 'DoT':6}{results[0]:11}{results[1]:14}{results[2]}")
        if args.watch and (results[1] != "Allowed" or results[2] != "Blocked"):
            raise ValueError("baseline required")
    if args.watch:
        if len(clients) < 2:
            parser.error("--watch needs an unaffected guide after the first guide")
        input("Retire guide 1 in another terminal. Press Enter within 25 seconds to check. ")
        if clients[0].query("school.test") != "Denied":
            raise ValueError("existing connection still active")
        if Client(args.guides[0]).query("school.test") != "Denied":
            raise ValueError("fresh connection still active")
        if any(c.query("school.test") != "Allowed" for c in clients[1:]):
            raise ValueError("control failed")
        print("Confirmed. Old settings denied on open and fresh connections. Controls still work.")


try:
    context = ssl.create_default_context(cafile=str(args.cert))
    main()
except (OSError, ValueError, TypeError, struct.error, http.client.HTTPException, EOFError):
    raise SystemExit("Check inconclusive. Verify the current certificate, guide and connection.") from None
