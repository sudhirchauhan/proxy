# HomeShield Cloud implementation plan

[Current PRD](PRD.md) · India · Controlled DNS trial

**First demonstration.** Two devices behind the same public IP request the same synthetic domain. One receives a normal answer and the other a policy block. Change one rule, verify the new answer, then revoke that configuration while its connection remains open. Repeat over both encrypted transports with the management tools stopped.

## 1. Architecture and boundaries

Use an existing DNS resolver for recursion, caching and DNSSEC. The [local trial](../README.md) uses dnsdist, a Go policy engine and Unbound. PowerDNS Recursor remains an alternative. Compare an alternative such as RethinkDNS if per-query identity, policy control, licensing or latency falls short. Prefer a supported extension over writing a DNS server. Choose the integration after testing both protocols.

```text
Local operator CLI + policy files + approved feeds
           | validate, compile, sign
           v
Versioned snapshot -> resolver A and resolver B
                           ^
Android / DoH client / router -> encrypted listener
                              -> configuration and revocation check
                              -> policy evaluation -> validating resolver
                              -> check answer aliases -> response
```

- **Local configuration.** Define a versioned schema for opaque household and device IDs, configuration digest, profile ID, household defaults, device overrides, domain rules, schedules, feed version and revocations. Keep signing keys and enrollment material outside version control. Use synthetic fixtures in CI.
- **Runtime.** Load an immutable snapshot locally. Evaluate requests without database lookups, remote account checks, analytics calls or a live CLI. Share only unmodified recursive answers. Never cache a policy result across configurations.
- **Privacy.** Disable query and access logging, including at TLS termination. Keep configuration paths, hostnames, IP addresses and domains out of diagnostic output. Use a test runner to measure response codes and timings. Check default resolver, proxy and crash output for unintended disclosure.
- **Integration boundary.** A future platform can supply versioned policy input and receive application status by revision. Only the trusted publisher signs snapshots. Keep customer identity, subscription state and log transport outside DNS processing.

## 2. Delivery sequence

These six proposed iterations are dependency ordered. Estimate calendar dates after the resolver trial. Roles describe responsibility and may be combined.

### A. Reproducible lab and protocol trial — DNS engineer and QA

Covers DNS-01, DNS-02 and DNS-11. Start here.

1. Create directories for resolver configuration, policy compiler, local CLI, fixtures, integration tests and deployment examples. Pin component versions and document licenses.
2. Provide a single local startup command, a private test CA and synthetic signed, unsigned and deliberately invalid zones. Bind only to the lab interface. Configure clients to trust the test CA explicitly.
3. Exercise DoH GET and POST, DoT, IPv4 and IPv6, TLS certificate validation, connection reuse and incorrect hostnames. Require TLS 1.2 or newer and prefer 1.3. Test valid signed answers and SERVFAIL for bogus signatures.
4. Verify the listener exposes the correct configuration context for each query. Measure baseline cold and warm latency. Record component choice, version, resource usage and unresolved platform limitations.

**Exit** — a clean checkout reproduces encrypted lookups and DNSSEC failures with no SaaS dependencies. Do not expose an unrestricted recursive resolver.

### B. Device provisioning and isolation — core engineer

Depends on A. Covers DEV-01–05 and DNS-09–10.

1. Implement local commands to validate configuration, issue settings, assign a profile, verify, rotate and revoke. Generate independent random identifiers for each installation. Deliver a unique DoH path or a DoT hostname suitable for Android Private DNS.
2. Check certificate coverage and hostname bootstrap. Treat the hostname as observable and shareable. It selects a policy and grants no administrative access. Apply rate limits and reject unknown or revoked identifiers before recursion.
3. Use a fresh, short-lived verification name answered locally only under the expected configuration. Document activation, removal and recovery. Do not create a persistent device activity record.
4. Run the first demonstration with two households and two devices in one household. Alternate requests against a warm cache. Repeat after changing IP, switching mobile data to Wi-Fi and reusing a TLS session.

**Exit** — zero incorrect policy decisions. Old settings stop working after rotation, including on open sessions. New settings remain usable.

### C. Filtering and family schedules — policy engineer and QA

Depends on B. Covers DNS-03–08 and PAC-01–06.

1. Normalize case, trailing dots and internationalized names. Match explicit names and subdomains on label boundaries. Test Unicode and ASCII equivalents, unrelated suffixes, CNAME chains and IPv4/IPv6 answers.
2. Implement Essential for malware and phishing, Privacy adding trackers, Family adding categories, Child adding restrictions and schedules, and Custom for explicit rules. Make ad blocking configurable.
3. Proposed conflict order is mandatory threat blocks, active restricted schedules, explicit deny, authorized allow, then category defaults. Resolve device overrides within household constraints. Document conflicts in validation output and test each pair.
4. Use a controllable clock for Asia/Kolkata bedtime, weekday, weekend and midnight boundaries. Recheck after a cache hit. Test short-lived synthetic block answers with the authenticated-data flag cleared. Measure client-side caching separately from resolver propagation.

**Exit** — every deterministic fixture passes on both transports. Demonstrate an allowed education domain during a category restriction and a mandatory malware block despite an allow rule.

### D. Feed updates and safe publication — core engineer and operations

Depends on C. Covers DNS-12 and policy propagation.

1. Start with offline lists. Before live ingestion confirm commercial rights, update terms and provenance. Validate downloads, format, signatures or published checksums where available, freshness and unexpected size changes.
2. Stage normalized data and run regression fixtures before promotion. Test interrupted downloads, empty lists and a feed that blocks a critical benign fixture. Keep the previous version on failure.
3. Publish signed monotonic snapshots atomically to two instances. Reject invalid signatures, incompatible schemas and replayed revisions. Recover the last valid snapshot after restart. Roll back by publishing a newer revision that preserves revocations.
4. Measure from accepted edit to correct answers on both nodes. Propose a ten-second connected-node revocation deadline. Withdraw a stale node from service when a healthy peer is available. Test partitions and document that an isolated node cannot learn new revocations. Resolve stale-node expiry policy before external use.

**Exit** — p95 propagation below ten seconds, no revoked configuration restored after rollback, and uninterrupted valid filtering during publisher downtime.

### E. India compatibility and quality trial — QA and operations

Depends on D and the external trial reviews in the PRD.

| Test | Procedure | Evidence |
|---|---|---|
| Access networks | Start with Android Private DNS on mobile data, a browser using DoH on broadband and OpenWrt on shared Wi-Fi. Include carrier-grade NAT, dual stack, blocked DoT and network changes. | Record network type, client version, transport, setup duration, fallback behavior and recovery. Flag silent plaintext fallback as a failure. |
| Regional placement | Compare candidate Indian deployments such as Mumbai and Hyderabad from multiple cities, including a smaller city. Sample at peak and off-peak times on at least two mobile and two fixed networks where available. | Report sample counts, p50/p95/p99, timeout rate and cold versus reused connections per network. Compare against the same client’s baseline. Avoid nationwide claims from a single location. |
| Filtering quality | Use independently labeled offline sets for India-relevant phishing and legitimate banking, UPI, education, government, commerce and regional-language domains. Keep evaluation data separate from feed construction. | Report false positives divided by benign samples and missed threats divided by malicious samples by category. Reproduce and resolve critical false positives. Do not visit malicious sites. |
| Usability | Give testers settings and installation instructions. Time activation through the fresh verification lookup. Test rollback to previous DNS. | Report the share completing within five minutes, including abandonments. Start with the original 80% goal. Separate operator provisioning time. |
| Resilience and cost | Stop one endpoint, restart the other after recovery and simulate feed and publisher outages. Ramp synthetic load until latency exceeds target. | Report client-specific failover, sustainable queries per second, memory per profile, bandwidth and INR per million queries including hosting and feed costs. |

**Exit** — compare results with the [core acceptance criteria](PRD.md#acceptance-for-the-technical-trial). List failed combinations and rerun after fixes. Expand to Windows, macOS, iOS, Linux and additional router firmware based on trial demand.

### F. Core release decision — engineering and product

Depends on E. Package pinned artifacts, checksums, license inventory, installation and rollback instructions, fixture results, compatibility matrix and unresolved risks. Repeat the first demonstration from a clean install. Block trial expansion on isolation failures, privacy leaks, unresolved critical security issues or unreliable revocation. Record observed limits before proposing production scale or availability commitments.

## 3. Work after the core trial

1. **Reuse assessment.** Inventory any existing project for IAM-01–10, DSH-01–10, BIL-01–11, PAC-10, logging, support, audit and administration. No source project is assumed. Compare license rights, maintainability, isolation, privacy controls, deployment cost and API compatibility. Record reuse, adapter, defer or build for each gap.
2. **Integration proof.** Map an existing tenant to an opaque household, publish a profile and revoke a device through an adapter. Reject unauthorized changes. Disconnect the platform and rerun DNS tests. Verify logging defaults cannot capture browsing history. Keep billing and reporting outside the query path.
3. **Commercial readiness.** Validate INR pricing and local payment options with Indian households. Reassess Indian legal obligations, production monitoring, incident response, independent security testing, disaster recovery, 10,000-household load and 30-day availability before paid launch. These remain separate from core acceptance.
4. **Security expansion.** Prioritize remaining DNS, parental and device features using trial results. Evaluate WireGuard and firewall enforcement with measured Indian bandwidth costs before promising network pause. Follow with private access, smart-home and ISP capabilities as demand warrants. See the [future backlog](PRD.md#future-security-requirements).
