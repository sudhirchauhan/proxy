"""Check a HomeShield deployment. Only send credentials to the intended HTTPS service."""
import argparse
import json
from pathlib import Path
import urllib.request as http
from urllib.error import HTTPError
from urllib.parse import urlsplit

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("base")
parser.add_argument("--child-token", type=Path)
args = parser.parse_args()
base = args.base.rstrip("/")
if args.child_token and urlsplit(base).scheme != "https":
    parser.error("Device credentials require HTTPS")


class NoRedirect(http.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


client = http.build_opener(NoRedirect())
with client.open(base + "/feeds", timeout=90) as response:
    feeds = json.load(response)
    if not feeds:
        raise SystemExit("Feeds pending")
    print(feeds)


def query(profile, name, key="", qtype=1):
    wire = bytearray.fromhex("123401000001000000000000")
    for label in name.split("."):
        wire.append(len(label))
        wire.extend(label.encode())
    wire.extend([0, 0, qtype, 0, 1])
    req = http.Request(base + "/" + profile + "/dns-query", bytes(wire),
                       {"Content-Type": "application/dns-message"})
    if key:
        req.add_header("Authorization", "Bearer " + key)
    try:
        with client.open(req, timeout=10) as response:
            result = response.read()
            assert result[:2] == wire[:2] and result[2] & 128
            status = result[3] & 15
            if status == 0:
                assert result[6:8] != bytes(2), "No answers"
    except HTTPError as error:
        status = error.code
    print(profile, name, qtype, status)
    return status


for profile in ("parent", "child"):
    assert query(profile, "example.org") == 403
    assert query(profile, "example.com") == 0
    assert query(profile, "www.google-analytics.com") == (3 if profile == "child" else 0)
if args.child_token:
    token = args.child_token.read_text().strip()
    assert query("parent", "example.org", token) == 403
    assert query("child", "example.org", token) == 0
    assert query("child", "example.org", token, 28) == 0
