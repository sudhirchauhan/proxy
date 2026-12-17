"""Exercise enrollment against a disposable private lab with an empty household.

Requires Chromium, Python Playwright, Pillow, zxing-cpp, OpenSSL and dnscrypt-proxy.
The browser route handler passes probe names through a real local router proxy.
This checks the web flow, not a physical browser's resolver preferences.
"""
import argparse
import base64
import hashlib
import io
import os
import plistlib
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import zxingcpp
from PIL import Image
from playwright.sync_api import sync_playwright

URL = "https://dns.home.test:19443"
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("cert", type=Path)
parser.add_argument("manager_key", type=Path)
args = parser.parse_args()
cert = args.cert.resolve()
pub = subprocess.check_output(["openssl", "x509", "-in", cert, "-pubkey", "-noout"])
der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub)
pin = base64.b64encode(hashlib.sha256(der).digest()).decode()


def query(name):
    msg = struct.pack("!6H", 123, 256, 1, 0, 0, 0)
    for label in name.split("."):
        msg += bytes([len(label)]) + label.encode()
    msg += struct.pack("!BHH", 0, 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect(("127.0.0.1", 5059))
        sock.send(msg)
        packet = sock.recv(4096)
    assert packet[:2] == msg[:2]
    return packet[3] & 15, packet[6:8]


def check_router(page, config):
    env = dict(os.environ, SSL_CERT_FILE=str(cert))
    proc = subprocess.Popen(["dnscrypt-proxy", "-config", config], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        assert proc.poll() is None
        assert query("school.test") == (0, b"\0\1")
        assert query("phishing.test") == (3, b"\0\0")

        def probe(route):
            name = urlsplit(route.request.url).hostname
            result = query(name)
            route.abort()
            assert result == ((3, b"\0\0") if "phishing" in name else (0, b"\0\1"))

        page.route(re.compile(r"^https://[a-f0-9]{32}\.(check|probe\.phishing)\.test/"), probe)
        page.click("#verify")
        page.get_by_text("Verified. Both", exact=False).wait_for(timeout=14000)
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def check_profile(path):
    xml = subprocess.check_output(["openssl", "cms", "-verify", "-inform", "DER",
                                   "-in", path, "-noverify"])
    settings = plistlib.loads(xml)["PayloadContent"][0]["DNSSettings"]
    assert settings["SupplementalMatchDomains"] == ["test", "fixture"]
    assert settings["ServerURL"].startswith(URL + "/d/")


with tempfile.TemporaryDirectory() as temp, sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=shutil.which("chromium"), args=[
        "--no-proxy-server", "--host-resolver-rules=MAP dns.home.test 127.0.0.1",
        "--ignore-certificate-errors-spki-list=" + pin])
    context = browser.new_context(permissions=["clipboard-read", "clipboard-write"])
    admin = context.new_page()
    admin.set_default_timeout(7000)
    admin.goto(URL + "/household")
    admin.fill("#secret", args.manager_key.read_text().strip())
    admin.click("#unlock button")
    for alias, platform in [("Study tablet", "browser"), ("Kitchen router", "openwrt"),
                            ("Test iPad", "apple"), ("Parent phone", "android")]:
        admin.click("#add")
        admin.fill("#name", alias)
        if platform != "browser":
            admin.select_option("#policy", "parent")
        admin.click("#create button")
        admin.wait_for_selector("#qr")
        png = base64.b64decode(admin.get_attribute("#qr", "src").split(",")[1])
        link = zxingcpp.read_barcode(Image.open(io.BytesIO(png))).text
        assert link.startswith(URL + "/enroll#")
        admin.click("#share")
        assert link == admin.evaluate("navigator.clipboard.readText()")
        admin.evaluate("navigator.clipboard.writeText('')")
        client = browser.new_page(viewport={"width": 360, "height": 810})
        client.set_default_timeout(6000)
        client.goto(link)
        assert "#" not in client.url
        client.select_option("#platform", platform)
        client.click("#claim button")
        client.wait_for_selector("#endpoint")
        assert client.evaluate("document.body.scrollWidth<=360")
        if platform == "openwrt":
            client.fill("#address", "127.0.0.1")
        if platform in ["apple", "openwrt"]:
            with client.expect_download() as download:
                client.click("#download")
            path = Path(temp) / download.value.suggested_filename
            download.value.save_as(path)
            if platform == "apple":
                check_profile(path)
            else:
                check_router(client, path)
        if platform == "browser":
            client.click("#testEndpoint")
            client.wait_for_selector("#samples li:nth-child(3)")
            assert client.locator("#samples li").all_text_contents() == [
                "school.test · Allowed", "phishing.test · Blocked", "ads.test · Blocked"]
            client.goto("about:blank")
            client.goto(link)
            client.click("#claim button")
            client.wait_for_selector("#error")
            assert "used" in client.inner_text("#error")
        client.close()
        if platform == "openwrt":
            admin.locator(".entry").filter(has_text="Kitchen router").get_by_text("Verified").wait_for()
        if admin.locator("#dialog").is_visible():
            admin.click("#close")
        admin.get_by_text(alias, exact=True).first.wait_for()
        print(platform, "passed")
    admin.locator(".entry").filter(has_text="Kitchen router").get_by_text("Verified").wait_for()
    browser.close()
