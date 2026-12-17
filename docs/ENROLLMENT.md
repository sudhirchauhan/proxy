# HomeShield M2.1 · Automated enrollment

A household manager creates a single-use setup link. A tester claims the link on the intended device and approves the operating system or browser change. The manager sees the recorded result of a two-probe DNS check. The private lab accepts synthetic traffic only. Never use it for everyday browsing.

## Start a disposable household

1. Use a trusted Linux machine with Bash, Go 1.24 or newer, OpenSSL and Unbound. Run one lab at a time. Configure the test machine to resolve `dns.home.test` to `127.0.0.1` through the lab's private bootstrap DNS or an existing local hosts mapping.
2. From the repository root run `./lab/enroll.sh`. It creates a temporary registry, a household, a private key file and test TLS material. It prints file paths only. Leave the terminal open. Stopping the script destroys this demo's registry and keys.
3. Open `https://dns.home.test:19443/household` in a prepared browser that trusts the lab endpoint. Use the contents of the printed manager key file to sign in. Keep the key private. Never share it with a client. Use the automated browser test below if you have no lab trust setup.
4. Choose **Add device**, enter a local alias, choose Parent, Child or Household default and select **Generate setup link**. Scan the QR on the target device or privately copy the link. The QR is generated locally. Only one claim can succeed within 15 minutes. Generating a replacement link cancels the previous link.
5. Select the proposed platform or change it before claiming. Save the previous configuration. Follow the instructions below and check DNS. The page attempts a check when you return from settings. Use **Check DNS** to retry. **Verified** records one successful check. It does not monitor the connection.
6. Under **Manage**, adjust the profile, replace settings or revoke access. Replacement immediately retires all existing device credentials before producing a new link. Revocation cancels pending enrollment and disables existing credentials. Restore normal DNS before voluntary removal. A lost device can be revoked immediately.

### Private network and certificates

The runner binds to loopback. A QR scan does not create network access. For another device, supply an isolated, access-controlled TCP pass-through from a private lab gateway to the loopback service on TCP 19443. Keep the client-facing name and port unchanged. Resolve `dns.home.test` through private bootstrap DNS. Configure the name independently of the DNS profile being installed. For Android Private DNS also route `*.home.test` to the gateway and pass TCP 853 to local TCP 19530. Never forward these ports publicly.

By default each run generates a one-day test certificate. For a prepared network set `LAB_CERT` and `LAB_KEY` to absolute paths for a trusted PEM chain and matching unencrypted key with wildcard coverage for `*.home.test`. The HTTPS service requires SNI and Host for `dns.home.test:19443`. Disable request logging on any intervening systems. Never install the lab CA on a personal device or disable certificate validation.

### Persistent household

Use the M2 registry if links and credentials should survive a restart. In one shell run the following from the repository root. Skip init if the registry already exists.

```sh
go run ./cmd/device init
./lab/run.sh private
```

In a second shell create a household or choose one from status.

```sh
go run ./cmd/device household add parent
go run ./cmd/device status
H=REPLACE_WITH_FULL_HOUSEHOLD_ID
go run ./cmd/device access "$H" .homeshield/manager.token
```

Use a fresh file for each key replacement. A new key cancels outstanding invitations for this household. Run `go run ./cmd/device access-off "$H"` to disable web management and cancel pending links while retaining active DNS settings. The local CLI remains available. See docs/M2.md for storage, rollback limits and the CLI test flow.

## Platform instructions

| Client | How to enroll | How to undo |
|---|---|---|
| Browser | Select Browser. Paste the entire URL into a compatible custom secure DNS provider and use strict mode. The private server only answers lab names. | Restore the previous browser provider. |
| Android Private DNS | Enter the hostname only. This requires private bootstrap, TCP 853 and a trust chain accepted by the Android system. Some Android versions require public validation probes that this synthetic lab cannot resolve. | Restore the saved Private DNS setting. |
| Android companion | Select Android companion and copy the invitation. Paste into the lab app, then approve VPN use. The app claims the link and checks the DNS route. | Tap Disconnect or stop the VPN in Android. The trial ends automatically after 15 minutes. Use a replacement link to start again. |
| iPhone, iPad, Mac | Download the CMS-signed profile and inspect the identity before approving installation through Settings. The profile targets test and fixture domain suffixes. | Remove the HomeShield profile from device management. |
| OpenWrt | Supply the private IPv4 address of the gateway, download the TOML file and follow the router instructions below. | Use the remove command below. |

**Android app.** Build with JDK 21 and Android SDK platform 35, build tools 35.0.0 and ANDROID_HOME set. Run `./android/build.sh` to test UDP packet processing, build and verify the debug-signed APK. It targets Android 10 or later. Only the lab hostname can use a user-installed lab trust anchor. The app holds its credential in memory and uses the original network for HTTPS. It routes UDP DNS through a local VPN and only forwards A/AAAA questions for .test and .fixture. Other system DNS is unavailable during the trial. Apps using independent DNS may bypass this route. The trial can replace an existing VPN. Use only a dedicated test device.

**Apple signing.** The runner uses a disposable test signing identity unless both `PROFILE_CERT` and `PROFILE_KEY` specify the operator's PEM certificate and corresponding unencrypted key by absolute path. A valid CMS signature proves integrity. A test signing identity does not confer Apple trust. The operator must independently verify the signer before any test installation.

**OpenWrt.** Use an isolated router with local recovery access, a configuration backup, exactly one dnsmasq instance, dnscrypt-proxy2, a free local TCP/UDP port 5059 and the trusted lab certificate chain. Transfer the trusted installer and the sensitive TOML file privately. They contain no manager key. The TOML contains a persistent credential and must be protected like a password.

```sh
sh homeshield.sh install homeshield.toml
# After the trial
sh homeshield.sh remove
```

The installer creates a dedicated procd service. It sends test and fixture names to the local proxy with a bootstrap exception for home.test. It checks school.test and attempts rollback if the check fails. Other suffixes keep the existing router configuration. The proxy handles one shared policy. Per-device DNS overrides can bypass it. Only the authenticated OpenWrt route handles dnscrypt-proxy's two synthetic NS readiness probes locally. Avoid sharing the downloaded proxy file or logging URLs. Remove the downloaded copy after setup.

## API and security boundary

The management API accepts the household key as an Authorization Bearer header. Requests use JSON. The manager first reads `GET /api/devices` and supplies the returned Revision on each edit. Conflicting writes return 409. Only the owner of that household can list or change its devices.

| Request | Purpose |
|---|---|
| POST /api/devices | Create a device with Alias and Profile, returning a link and local QR |
| POST /api/devices/{id}/enrollment | Replace a pending or expired invitation, or enroll an inactive device |
| POST /api/devices/{id}/rotate | Retire active credentials and return a new invitation |
| POST /api/devices/{id}/assign | Change Profile and require a fresh check |
| DELETE /api/devices/{id} | Retire all credentials and cancel pending setup |
| POST /api/claim | Exchange a one-time invitation Bearer value and Platform for device settings |
| POST /api/profile | Download the signed profile with the active Apple device credential |
| POST /api/check, POST /api/result | Create a 60-second challenge and poll with its Nonce using the issued credential |

Invitation secrets appear in URL fragments. The page removes them from the address bar and exchanges them in an authorization header only on explicit claim. Copying the link can still expose it through clipboard history. The dashboard uses an in-memory household key. Device aliases, credential digests, platform, pending expiry and verification flags are private registry data. No browsing history is stored. Credential selectors can be copied. A verification demonstrates use of a route, not ownership of the physical device. Both an allowed probe and a synthetic threat block must reach the intended selector and current revision. A browser check covers only that route. If configuration changes during verification, run a new check.

## Verification

```sh
go vet ./...
go test -race ./...
./lab/run.sh private-test
./lab/run.sh test
```

For a complete web smoke test, start a **fresh disposable** household with `./lab/enroll.sh` and use the two file paths it prints. Install Chromium, Python Playwright, Pillow, zxing-cpp, OpenSSL and dnscrypt-proxy 2.1.8 on the test machine. Run in a second shell from the repository root.

```sh
python3 lab/check-enrollment.py /path/to/cert.pem /path/to/manager.token
```

The test pins the run's public key in an isolated browser, decodes QR images, checks one-use links and mobile layout, validates the Apple signature and payload, and sends the verification names through a real loopback dnscrypt-proxy instance using the downloaded configuration. A test interception passes those names to the proxy. Native browser DNS adoption, physical Android and Apple installation, OpenWrt firmware changes and mobile network transitions require separate device testing. The public Render service does not expose this lab.
