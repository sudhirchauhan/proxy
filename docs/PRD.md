# HomeShield Cloud product requirements

**Revision 1.2 · India first · Core DNS release**

This revision supersedes the [original proposal](PRD_ORIGINAL.md) for planning. The original remains an archive. Its priorities, geography, commercial assumptions and launch dates no longer govern delivery. See the [implementation plan](IMPLEMENTATION_PLAN.md) for sequencing and tests.

## Product outcome

An Indian household can protect an Android phone on mobile data and a compatible home network on broadband using encrypted DNS. A device keeps its assigned filtering rules when it changes networks. Two households sharing a public IP can enforce different policies. The first release is a controlled technical trial with operator-provisioned settings. It must run independently of any SaaS project.

Start with families, privacy-conscious users and households sharing a router. Test common Indian use cases including legitimate banking, UPI payment flows, education, government services and regional-language sites. Use synthetic examples of related phishing domains. DNS protection cannot inspect payment transactions, remove malware, terminate existing connections or prevent every bypass.

## Level 1 standalone application

A single household can run [HomeShield locally](../gateway/README.md) with a loopback console, persistent settings and no hosted account. Support standard LAN DNS over UDP and TCP, DoT by source IP and DoH by revocable device URL. A shared Pi-hole or AdGuard Home frontend represents one source. Keep all listeners private by default. Remote access on mobile data and per-device DoT identity remain separate trial scenarios.

## First release

1. An operator selects Essential, Privacy, Family, Child or Custom, generates device settings locally and shares them securely with the tester.
2. The tester configures Android Private DNS, a DoH client or a compatible router and verifies protection through a controlled lookup. A router represents one shared policy unless it can distinguish downstream devices.
3. The operator changes a domain rule or bedtime schedule. The resolver applies it without requiring account creation, client reinstallation or a live management service.
4. The operator can revoke and replace a configuration. No user directory, customer database, dashboard, logging pipeline, payment provider or reporting service is required.

The tables preserve original IDs for traceability. DEV-01 through DEV-05 cover local provisioning and verification in this release. Persistent last-seen status and self-service device management move to the later platform.

## Core requirements

| ID | Capability |
|---|---|
| DNS-01 | DNS over HTTPS (DoH) |
| DNS-02 | DNS over TLS (DoT) |
| DNS-03 | Known malware domain blocking |
| DNS-04 | Known phishing domain blocking |
| DNS-05 | Advertisement blocking |
| DNS-06 | Tracker blocking |
| DNS-07 | Custom domain allowlists and blocklists |
| DNS-08 | Content category filtering |
| DNS-09 | Household-specific DNS policies |
| DNS-10 | Device-specific DNS configurations |
| DNS-11 | DNSSEC validation |
| DNS-12 | Automated threat intelligence updates |
| DNS-13 | Private network DNS over UDP and TCP with source IP overrides |
| DNS-14 | AdGuard Home and Pi-hole upstream integration |
| PAC-01 | Restrictive child preset without collecting child identity or age |
| PAC-02 | Adult content filtering |
| PAC-03 | Gambling website filtering |
| PAC-04 | Configurable social media filtering |
| PAC-05 | Internet access schedules for supported domains |
| PAC-06 | Bedtime browsing restrictions |
| DEV-01 | Register a device locally under an opaque household ID |
| DEV-02 | Assign a local alias and profile |
| DEV-03 | Generate unique encrypted DNS settings |
| DEV-04 | Verify connectivity with a fresh test lookup, without retaining device history |
| DEV-05 | Revoke a configuration including on open connections |

### Acceptance for the technical trial

- All deterministic allow, block, category, schedule, alias, DNSSEC and revocation cases pass over DoH and DoT. No policy crosses household or device boundaries, including with shared IPs and warm caches.
- Target cached processing p95 below 10 ms, end-to-end DNS p95 below 50 ms per tested Indian network and policy propagation p95 below 10 seconds. Report unsupported networks and failures separately.
- Test independent benign and malicious datasets, report false positives and false negatives, and resolve any confirmed breakage of critical Indian services before expanding the trial.
- Demonstrate last-valid policy recovery, feed rollback and endpoint failure handling. Keep raw query history off. Retain only synthetic test results and aggregate benchmark measurements.
- Use Asia/Kolkata as the default schedule zone. Test setup instructions in English and, provisionally, Hindi. Select further languages with local participants. Assess Indian hosting options using measured latency, reliability and INR cost.
- Before external testing, review applicable Indian privacy and cybersecurity requirements, including the DPDP Act and applicable rules, CERT-In directions, child protections, incident handling and any mandatory record retention. Confirm feed and software rights. Limit trials to synthetic lab traffic until outstanding obligations are addressed.

## SaaS integration requirements

| ID | Capability |
|---|---|
| IAM-01 | Email-based customer registration |
| IAM-02 | Passkey or password authentication |
| IAM-03 | Multi-factor authentication |
| IAM-04 | Household creation |
| IAM-05 | Household member invitations |
| IAM-06 | Role-based access control |
| IAM-07 | Password and account recovery |
| IAM-08 | Session and device revocation |
| IAM-09 | Social identity provider integration |
| IAM-10 | Partner identity federation |
| PAC-10 | Policy change notifications |
| DSH-01 | Household security overview |
| DSH-02 | Blocked DNS request statistics |
| DSH-03 | Registered device overview |
| DSH-04 | Security profile management |
| DSH-05 | Protection status indicators |
| DSH-06 | Weekly security summary |
| DSH-07 | Security event notifications |
| DSH-08 | Network traffic statistics |
| DSH-09 | Household security recommendations |
| DSH-10 | Exportable privacy-controlled reports |
| BIL-01 | Free subscription tier |
| BIL-02 | Monthly paid subscriptions |
| BIL-03 | Annual paid subscriptions |
| BIL-04 | Subscription upgrades and downgrades |
| BIL-05 | Secure payment processing |
| BIL-06 | Invoices and billing history |
| BIL-07 | Device and usage entitlement enforcement |
| BIL-08 | Self-service subscription cancellation |
| BIL-09 | Promotional codes |
| BIL-10 | ISP subscription provisioning |
| BIL-11 | Partner revenue-sharing reports |

Evaluate an existing project first for accounts, administration, logging, billing, reporting, support and customer onboarding. Build only uncovered capabilities after the core trial. Explicitly review data handling before enabling any logging integration. Determine INR pricing, payment methods, tax treatment, support and commercial service targets from Indian pilot evidence. No paid launch is implied by a successful technical trial.

## Future security requirements

| ID | Capability |
|---|---|
| DNS-13 | Regional resolver selection |
| DNS-14 | Advanced DNS tunnelling detection |
| PAC-07 | Homework and study profiles |
| PAC-08 | Temporary access exceptions |
| PAC-09 | Full network-level internet pause |
| DEV-06 | QR-code onboarding where supported |
| DEV-07 | Automated device discovery |
| DEV-08 | Device security posture assessment |
| DEV-09 | IoT device classification |
| SIA-01 | WireGuard-based encrypted connectivity |
| SIA-02 | Cloud security gateway selection |
| SIA-03 | Automatic tunnel reconnection |
| SIA-04 | Configurable split tunnelling |
| SIA-05 | VPN kill switch on supported platforms |
| SIA-06 | DNS and IPv6 leak protection |
| SIA-07 | Public Wi-Fi protection |
| SIA-08 | Gateway failover |
| SIA-09 | Automatic gateway latency optimization |
| FW-01 | Stateful cloud firewall |
| FW-02 | Outbound IP reputation filtering |
| FW-03 | Port and protocol policies |
| FW-04 | Default-deny unsolicited inbound connectivity |
| FW-05 | Connection rate limiting |
| FW-06 | Tenant-specific firewall policies |
| FW-07 | Network intrusion detection |
| FW-08 | Network intrusion prevention |
| FW-09 | Geographic IP restrictions |
| FW-10 | Advanced network threat analytics |
| ZTA-01 | Secure remote access to household resources |
| ZTA-02 | Identity-based resource authorization |
| ZTA-03 | Device-level access policies |
| ZTA-04 | Private network connectivity |
| ZTA-05 | Access without public inbound port forwarding |
| ZTA-06 | Secure NAS access |
| ZTA-07 | Home Assistant integration |
| ZTA-08 | Session and credential revocation |
| ZTA-09 | Device posture-based authorization |

Reassess these extensions after DNS validation. Full internet pause requires a supported tunnel or router. Firewall protection applies only to routed traffic. Keep endpoint antivirus, TLS interception, private message monitoring and proprietary hardware outside the initial scope.
