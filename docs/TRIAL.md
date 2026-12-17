# HomeShield M2 and M2.1 test guide

Test one-time enrollment, per-device DNS, policy changes, credential replacement and revocation. Use fictional device names. The trial only handles synthetic DNS records. Keep your normal browser, phone and router DNS settings unchanged for the first test.

## Start on a Linux desktop

Use a regular user account with Bash, Go 1.24 or newer, Unbound, OpenSSL and Chromium or Google Chrome available on PATH. The first build downloads Go dependencies. Run one lab at a time. Extract the archive, open a terminal at the folder containing go.mod and run

```sh
./lab/enroll.sh --browser
```

If your extractor dropped executable permissions, run `chmod +x lab/*.sh android/build.sh` first. The command opens a temporary browser profile, maps dns.home.test to loopback, bypasses proxies for that profile and accepts only the generated lab key as a certificate exception. Keep this window for the lab only. Your usual browser profile, system DNS and trust store are unchanged.

Open the **Temporary household key file** printed in the terminal in a local text editor. Paste its contents into **Household key**. Never send it to a client. Close the temporary browser or press Ctrl+C to stop. This discards the household and its credentials. For persistent state or your own TLS credentials, use [the private setup guide](ENROLLMENT.md).

## Test in three tabs

Leave **Devices** open. Use two more tabs in the same temporary browser for the two clients. These tabs simulate independent credentials. They share one browser DNS configuration.

1. Add **Study tablet** with Child. Copy the setup link into the second tab, select Browser, then **Get settings** and **Test endpoint**. Keep the setup tab open. The URL is a secret. Reopening the same invitation should fail. Unused links expire after 15 minutes.
2. Add **Office laptop** with Parent. Repeat in the third tab. Compare results in both tabs.

| Query | Study tablet | Office laptop |
| --- | --- | --- |
| school.test | Allowed | Allowed |
| phishing.test | Blocked | Blocked |
| ads.test | Blocked | Allowed |

3. Under **Manage**, change Study tablet to Parent. Save and test both endpoints again. Both should allow ads.test. Change Study tablet back to Child and repeat.
4. Choose **Replace settings** on Study tablet. Confirm. The old endpoint should fail immediately. Claim the new link in another tab. Office laptop should still work.
5. Revoke Study tablet. Its replacement URL should fail. Office laptop should still work. Sign out when done.

**Test endpoint** sends real DoH messages to the issued URL. A device stays at **Check needed** until both verification probes arrive through its assigned DNS route. **Verified** records a past check. It cannot prove hardware identity or ongoing protection. Changing your browser provider may prevent ordinary browsing and some browsers reject a synthetic-only provider. Use a dedicated client and restore the original settings after each trial.

## Local verification and hardware

Stop the interactive lab first. Install a C compiler for Go's race detector, then run

```sh
go test -race -count=1 ./...
go vet ./...
./lab/run.sh private-test
```

Expect PASS for the private lab, including two households, DoH and DoT. The [M2 operator guide](M2.md) covers persistent registries, per-household and per-device rules, CLI checks and recovery. The [enrollment guide](ENROLLMENT.md) covers the browser automation suite, Android app build, Apple signing and OpenWrt installation and removal.

For a physical device run `./lab/enroll.sh` with the private gateway and trusted certificate setup in the enrollment guide. Loopback on a phone points to the phone. Scanning a QR code alone cannot reach your PC. Keep the gateway private. Save original settings and verify rollback before changing another device.

| Target | Check on a dedicated test device | Finish |
| --- | --- | --- |
| Browser | Configure the issued DoH URL, return to setup and check both probes | Restore the previous provider |
| Android Private DNS | Bootstrap the wildcard hostname and forward TCP 853 to local 19530. Check system acceptance separately | Restore Private DNS |
| Android companion | Use the debug APK on Android 10+, paste an unused invitation and approve the temporary VPN | Tap Disconnect and check that ordinary DNS works again |
| Apple | Inspect the signer and domain scope before approving the test profile. Check both probes | Remove the profile |
| OpenWrt | Back up configuration, install on a test router and compare a client using router DNS with one using a different resolver | Run the removal command and check the backup |

## Separate Render trial

The hosted mode supports the household web UI and browser DoH over HTTPS. Use the same three-tab test in a normal browser with the trial's **TRIAL_MANAGER_KEY** from the Render service's Environment page. It has one temporary household. Sleep, restart or deployment can erase all devices and links. The key remains valid until replaced. Hosting intermediaries may see URL credentials. Use synthetic data only.

For operators, use an independent single-instance Docker web service with the command `bash lab/run.sh hosted`, auto-deploy off, health check `/healthz` and a fresh private value for TRIAL_MANAGER_KEY. Generate it with `openssl rand 32 | base32 | tr A-Z a-z | tr -d '=\n'` in a trusted shell. Render supplies PORT and RENDER_EXTERNAL_HOSTNAME and terminates TLS. This mode exposes no DoT listener, operator socket or public recursion. Keep the existing demo service separate. Use the local lab for platform installation tests.
