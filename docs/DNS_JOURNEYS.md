# HomeShield DNS user journeys

[Run the M2 private lab](M2.md) · Journeys 1, 2, 3 and 8 have operator commands and synthetic tests. Native client checks require a prepared device.

[Product requirements](PRD.md) · [Engineering plan](IMPLEMENTATION_PLAN.md) · [All four boards](dns/overview.jpg)

These scenarios describe the proposed India trial. A household member changes settings on their own device. A trusted operator issues configurations and edits rules locally. The illustrated cards represent instructions, native settings, one-time checks and local command results. They do not require a customer account, history service or management portal. All .example addresses are fictional. Never paste them into a real device.

## 1. Give two devices different protection

**Trigger** — A parent wants basic security for their phone and stricter rules on a shared study tablet. Both use the same broadband connection. DEV-01–03, DNS-09–10, PAC-01.

1. Ask which devices share settings and which need separate rules. Explain that everyone using the tablet gets the same restrictions. Collect aliases only.
2. Create one opaque household reference. Assign Essential to Parent phone and Child to Study tablet. Preview the rules with the parent before publishing.
3. Issue distinct random configuration identifiers. Hand over the matching DoT hostname or DoH URL privately with the alias and removal instructions. Never identify a household by public IP.
4. Run a unique test on each client. Try the same synthetic restricted name on each in alternating order to exercise the shared cache.

**Pass** — The phone resolves the name and the tablet gets a policy refusal or synthetic negative answer. A different household behind the same carrier IP is unaffected. If the assignments are reversed, stop enrollment, correct the mapping and retest. Rotate settings if shared with the wrong recipient.

## 2. Activate Android Private DNS on mobile data

![Android setup and fresh verification](dns/android.jpg)

**Trigger** — A tester receives their hostname and wants protection on the way to work. DNS-02, DEV-04.

1. Start the activation timer when the guide opens. Save the previous Private DNS mode. Turn off Wi-Fi for this test and confirm mobile connectivity.
2. Copy just the hostname. Search Android Settings for Private DNS, select the provider hostname option, paste and save. Menu wording varies by manufacturer.
3. Return to the check. Use a fresh random name under a controlled test zone and verify the expected configuration and encrypted transport at the resolver. Run a separate synthetic threat check with a known positive control.
4. Show “DNS verified on mobile data” only when both checks agree. Repeat on Wi-Fi. A phone browser with independent DoH can take a different path, so test the system resolver separately.

**Recovery** — For “Private DNS server cannot be accessed”, check for a pasted URL, a typo, incomplete captive portal sign-in or a network blocking DoT. Restore the previous mode if connectivity is lost. Mark protection unverified and retry on another network. Never describe automatic fallback as protected.

**Pass** — Record elapsed time and whether help was needed. Aim for at least 80% of trial users to verify within five minutes. Count abandoned attempts.

## 3. Protect a browser on a shared laptop

**Trigger** — A student can change browser settings but cannot administer the laptop. DNS-01, DNS-05–06, DEV-03–04.

1. Issue a Privacy profile with ad filtering explicitly enabled. Save the browser’s current secure DNS setting. Select a custom DoH provider and paste the entire HTTPS endpoint including its path.
2. Choose strict encrypted resolution where supported. Verify in that browser with fresh synthetic names for ordinary content, a tracker and a separate advertising domain.
3. Expect ordinary content to resolve and both optional domains to be filtered. Repeat outside the browser to demonstrate the coverage boundary. First-party ads sharing a content domain may remain.
4. If the browser rejects the URL, check provider support and certificate validity. If managed settings prohibit changes, restore the original selection and use an authorized router or device configuration.

**Pass** — Show “Verified in this browser”. Make no claim about other applications. Remove the custom provider before handing a shared browser profile to someone else.

## 4. Extend protection to the home network

![OpenWrt guide and devices using different resolvers](dns/router.jpg)

**Trigger** — A family wants a shared policy for a TV and laptops without installing apps. DNS-01, DNS-08–10.

1. Confirm router firmware and encrypted upstream support. Keep local administrator access, export a backup and record IPv4 and IPv6 DNS settings. Agree on a rollback window.
2. Issue one Family endpoint for the router. Configure the encrypted client with the full URL, certificate validation and supported bootstrap method. Disable unintended plaintext fallback. Advertise the router as DNS to LAN clients on both IP versions.
3. Reconnect a laptop and verify the Family profile. Test an Android phone with its own Private DNS. Explain why the phone can still report Essential. For a TV without a test browser, mark coverage unverified unless a controlled test is possible.
4. Restart the router and repeat. If a normal lookup fails, restore the backup locally, renew client leases and confirm ordinary connectivity.

**Pass** — Router-dependent clients use Family after reboot. No claim of per-person control or automatic coverage of every device.

## 5. Keep learning sites available at bedtime

![Local profile, schedule and simulated policy results](dns/family.jpg)

**Trigger** — A parent requests a nightly social media restriction on the study tablet. PAC-01–06, DNS-07–10.

1. Confirm the tablet alias and review the Child preset. Keep adult and gambling categories restricted all day. Schedule social domains from 21:00 inclusive to 07:00 exclusive in Asia/Kolkata every night.
2. Preview synthetic cases using the local policy evaluator. Check Friday through Saturday to catch midnight errors.

| IST | Social on tablet | Learning on tablet | Social on parent phone |
|---|---|---|---|
| 20:59 | Allow | Allow | Allow |
| 21:00 | Block | Allow | Allow |
| 00:01 | Block | Allow | Allow |
| 06:59 | Block | Allow | Allow |
| 07:00 | Allow | Allow | Allow |

3. Publish once. Display “Applying” until both resolvers acknowledge the revision. Verify with uncached names and measure propagation against the p95 target of under ten seconds.
4. If results differ, keep the change pending and check revision and zone. Revert using a new revision if needed. Explain that a cached answer or open stream may outlast bedtime.

**Pass** — The matrix matches and mandatory threat blocks remain active at every boundary. No browsing history is needed to explain the rule.

## 6. Respond to a suspected UPI phishing link

**Trigger** — A tester receives a simulated payment message. DNS-03–04, DNS-11–12.

1. In the lab, classify a controlled test hostname as phishing. Use a separate malware fixture and a known benign payment-service fixture. Never ask the tester to visit a real suspicious link or make a payment.
2. Request the synthetic names. The resolver blocks the first two, including a fixture reached through an alias. The benign control resolves. The browser may show only an address error.
3. The guide advises “Stop here. Open your payment app directly. Never share a UPI PIN or OTP.” Avoid inferring a confirmed attack or transaction outcome.
4. The operator checks the fixture against the active feed locally. Try a manual allow rule against a mandatory block. It must remain blocked. A bogus DNSSEC signature should produce a validation failure distinct from the policy decision in the test harness.

**Pass** — Ordinary payment-service resolution works. DNS filtering provides no assurance about a transaction, a QR code or a new domain absent from the feed.

## 7. Recover a school site blocked by mistake

![Browser failure, connection test and local exception preview](dns/recovery.jpg)

**Trigger** — A class starts in ten minutes and the learning site fails. DNS-07–08, PAC-04.

1. Check an unrelated benign control and run fresh verification. If both fail, troubleshoot connectivity before editing policy. If the site alone fails, share only its hostname privately, excluding paths, student IDs and sign-in links.
2. The operator evaluates the name and alias chain against the current tablet policy. If no rule matches, investigate site availability or DNSSEC. Never bypass certificate or signature validation.
3. For a confirmed category mistake, verify the domain with the school and obtain approval for an exact-name tablet exception. Avoid wildcard exceptions. If a threat or mandatory schedule rule wins, explain the conflict and leave it intact.
4. Publish, wait for acknowledgment, account for negative cache expiry and retry. Check that another restricted name remains blocked and a second household is unchanged. Remove the exception after the feed is corrected.

**Pass** — The lesson opens while unrelated restrictions remain. The operator can reproduce the decision without retrieving anyone’s DNS history.

## 8. Replace a lost phone or leaked configuration

**Trigger** — A parent loses a phone or accidentally shares a setup screenshot. DEV-05, DNS-09–10.

1. Confirm the request through the established operator handover process. Identify the correct alias and revoke its old configuration. Leave other devices untouched.
2. Check both resolvers on a fresh connection and an already-open encrypted connection. A new lookup with the old identifier must fail even against a warm cache. Report pending status if either resolver is unreachable.
3. Issue a new random configuration for the replacement phone. Repeat journey 2. Test a restart and policy rollback to ensure the old identifier stays revoked.
4. For voluntary removal, restore the previous DNS settings before revocation to avoid disconnecting the device. A lost phone may need manual settings recovery if found.

**Pass** — Only the replacement and unaffected clients work. Revocation removes resolver access. It cannot lock a phone or erase cached data.

## 9. Keep protection during an update failure

**Trigger** — A scheduled feed download is truncated while a household switches from broadband to mobile data. DNS-12, DNS-01–04.

1. In staging, supply a malformed feed and then a syntactically valid feed that blocks a critical benign fixture. Reject both before activation.
2. Stop the publisher. Verify that each resolver still applies its last valid rules. Move the phone between networks and run new checks. Stop one resolver and record actual client failover behavior.
3. If no encrypted endpoint is available, show “Cannot verify DNS”. Offer the saved recovery steps. Avoid silently switching to plaintext.
4. Restore service, publish a validated newer revision and recheck both nodes, including previously revoked identifiers.

**Pass** — No invalid feed becomes active. The result distinguishes a working older policy from a verified current revision. Record only aggregate lab timings and synthetic outcomes.

## Trial evidence

For each run record journey number, client and version, network type, synthetic fixture revision, expected and observed outcome, elapsed time, help needed and recovery outcome. Exclude raw queries, public IPs, live configuration identifiers and personal data. Treat all mock results as example copy until measured.
