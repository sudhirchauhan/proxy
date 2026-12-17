"""Smoke test a running HomeShield demo with Python 3 and no dependencies."""
import base64
import sys
import urllib.error
import urllib.request

base = sys.argv[1].rstrip("/")
with urllib.request.urlopen(base + "/healthz", timeout=90) as response:
    assert response.read() == b"ok"

for sample, expected in [("ads", (0, 3)), ("school", (0, 0)), ("malware", (3, 3)), ("other", (403, 403))]:
    packet = bytes.fromhex("123401000001000000000000") + bytes([len(sample)]) + sample.encode() + b"\x04test\x00\x00\x01\x00\x01"
    for profile, code in zip(("parent", "child"), expected):
        url = f"{base}/{profile}/dns-query"
        encoded = base64.urlsafe_b64encode(packet).rstrip(b"=").decode()
        for req in [url + "?dns=" + encoded, urllib.request.Request(url, packet, {"Content-Type": "application/dns-message"})]:
            try:
                with urllib.request.urlopen(req, timeout=10) as response:
                    assert response.headers.get_content_type() == "application/dns-message"
                    answer = response.read()
                    assert answer[:2] == packet[:2] and answer[2] & 128
                    assert answer[3] & 15 == code
                    assert (answer[6:8] != b"\x00\x00") == (code == 0)
            except urllib.error.HTTPError as error:
                assert error.code == code == 403
    print(sample, "GET and POST passed")
