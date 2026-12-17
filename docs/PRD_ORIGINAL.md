# Product Requirements Document
## HomeShield Cloud – Consumer SASE-as-a-Service

| Document attribute | Details |
|---|---|
| Product name | HomeShield Cloud (working name) |
| Version | 1.0 |
| Date | 17 December 2026 |
| Status | Proposed |
| Product category | Consumer Cybersecurity / SASE |
| Delivery model | Cloud-native SaaS |
| Architecture | Open-source-first, multi-tenant |
| Business model | B2C and B2B2C |
| Initial market | Switzerland |
| Expansion market | Europe |
| Target customers | Households, families, remote workers and ISPs |

# 1. Executive Summary

HomeShield Cloud is a cloud-delivered Secure Access Service Edge (SASE) platform designed to protect individuals, families and connected home devices against internet-based threats.

The platform combines secure DNS, cloud firewalls, secure internet connectivity, parental controls, Zero Trust Network Access and centralized security management into a subscription-based service.

Unlike enterprise SASE platforms, HomeShield Cloud prioritizes simplicity, affordability, privacy and automated security enforcement.

The service shall be accessible through mobile devices, computers, browsers and compatible home routers without requiring customers to operate their own security infrastructure.

The platform will leverage mature open-source technologies to reduce licensing costs, avoid vendor lock-in and enable flexible deployment across cloud infrastructure providers.

# 2. Product Vision

To make enterprise-grade internet security accessible, affordable and easy to use for every household.

## 2.1 Mission

Provide a single cloud-based security service that protects a household's digital environment regardless of device, network or physical location, wherever supported security configurations are active.

## 2.2 Value Proposition

- One security subscription for the entire household.
- Protection at home and while travelling.
- No mandatory proprietary hardware.
- Simple installation and configuration.
- Privacy-first security architecture.
- Centralized family security management.
- Affordable subscription pricing.
- Open-source-powered security infrastructure.

## 2.3 Product Positioning

HomeShield Cloud shall bridge the gap between consumer VPN services, DNS security providers, parental control applications and enterprise SASE platforms.

# 3. Problem Statement

Modern households operate numerous internet-connected devices, including smartphones, laptops, smart televisions, gaming consoles, cameras and IoT appliances.

Existing consumer security products are fragmented.

| Problem | Product opportunity |
|---|---|
| Security tools require separate subscriptions | Unified subscription |
| Home firewalls do not protect users travelling | Cloud-delivered protection |
| VPNs primarily focus on connectivity and privacy | Integrated security enforcement |
| Parental controls are device-dependent | Centralized household policies |
| IoT devices cannot run security agents | Router-based protection |
| Enterprise SASE is expensive and complex | Consumer-focused SaaS |
| Users lack security visibility | Simplified security dashboard |
| Self-hosted security requires expertise | Fully managed infrastructure |

# 4. Product Objectives

## 4.1 Business Objectives

- Establish a recurring subscription revenue model.
- Minimize dependencies on commercial security software licenses.
- Develop a scalable multi-tenant cybersecurity platform.
- Maintain sustainable infrastructure costs per household.
- Enable future white-label offerings for telecommunications providers.
- Create opportunities for geographic expansion.

## 4.2 Customer Objectives

- Activate initial protection within five minutes.
- Manage household security through a single interface.
- Reduce exposure to known malicious domains and network threats.
- Protect supported devices across different networks.
- Provide transparent and configurable privacy settings.
- Simplify age-appropriate internet access management.

# 5. Target Customer Segments

| Segment | Primary requirement | Priority |
|---|---|---|
| Families with children | Safe browsing and parental controls | P0 |
| Privacy-conscious individuals | Encrypted DNS and tracker blocking | P0 |
| Non-technical households | Automated internet security | P0 |
| Remote workers | Secure connectivity | P1 |
| Frequent travellers | Public Wi-Fi protection | P1 |
| Smart home owners | IoT network security | P2 |
| Homelab enthusiasts | Zero Trust remote access | P2 |
| ISPs and telecom operators | White-label security services | P2 |
| Small businesses | Lightweight SASE | Future |

P0 = MVP; P1 = Phase 2; P2 = Phase 3 or later.

# 6. Product Scope

## 6.1 In Scope

- Secure DNS resolution.
- Malware and phishing domain blocking.
- Advertisement and tracker blocking.
- Category-based content filtering.
- Household and device management.
- Parental controls.
- Cloud-delivered VPN connectivity.
- Firewall as a Service.
- Network intrusion prevention.
- Zero Trust Network Access.
- Security reporting.
- Subscription and billing management.
- Router integration.
- Regional security points of presence.
- White-label administration.

## 6.2 Out of Scope for Initial Release

- Antivirus and endpoint malware removal.
- Full HTTPS/TLS interception.
- Enterprise data loss prevention.
- Full Cloud Access Security Broker functionality.
- Enterprise SD-WAN orchestration.
- Proprietary router manufacturing.
- Monitoring private messages or personal communications.
- Guaranteed protection against every cybersecurity threat.

# 7. User Roles

| Role | Permissions |
|---|---|
| Household owner | Billing, household settings, device and policy administration |
| Household administrator | Manage devices and authorized security policies |
| Adult member | View own protection status and personal settings |
| Child profile | Age-appropriate restricted internet policies |
| Platform administrator | Infrastructure and service administration |
| Support operator | Restricted, audited customer support access |
| ISP administrator | Manage authorized partner subscriptions and branding |

Adult members must retain appropriate privacy protections. Household administration shall not provide covert surveillance capabilities.

# 8. Functional Requirements

## 8.1 Identity and Account Management

| ID | Requirement | Priority |
|---|---|---|
| IAM-01 | Email-based customer registration | P0 |
| IAM-02 | Passkey or password authentication | P0 |
| IAM-03 | Multi-factor authentication | P0 |
| IAM-04 | Household creation | P0 |
| IAM-05 | Household member invitations | P0 |
| IAM-06 | Role-based access control | P0 |
| IAM-07 | Password and account recovery | P0 |
| IAM-08 | Session and device revocation | P0 |
| IAM-09 | Social identity provider integration | P1 |
| IAM-10 | Partner identity federation | P2 |

## 8.2 Secure DNS Service

| ID | Requirement | Priority |
|---|---|---|
| DNS-01 | DNS over HTTPS (DoH) | P0 |
| DNS-02 | DNS over TLS (DoT) | P0 |
| DNS-03 | Known malware domain blocking | P0 |
| DNS-04 | Known phishing domain blocking | P0 |
| DNS-05 | Advertisement blocking | P0 |
| DNS-06 | Tracker blocking | P0 |
| DNS-07 | Custom domain allowlists and blocklists | P0 |
| DNS-08 | Content category filtering | P0 |
| DNS-09 | Household-specific DNS policies | P0 |
| DNS-10 | Device-specific DNS configurations | P0 |
| DNS-11 | DNSSEC validation | P0 |
| DNS-12 | Automated threat intelligence updates | P0 |
| DNS-13 | Regional resolver selection | P1 |
| DNS-14 | Advanced DNS tunnelling detection | P2 |

DNS policies must be associated with a household or device using revocable configuration identifiers.

The DNS service must enforce tenant isolation and prevent cached policy decisions from affecting unrelated households.

## 8.3 Parental Controls

| ID | Requirement | Priority |
|---|---|---|
| PAC-01 | Child-specific security profiles | P0 |
| PAC-02 | Adult content filtering | P0 |
| PAC-03 | Gambling website filtering | P0 |
| PAC-04 | Configurable social media filtering | P0 |
| PAC-05 | Internet access schedules for supported domains | P0 |
| PAC-06 | Bedtime browsing restrictions | P0 |
| PAC-07 | Homework and study profiles | P1 |
| PAC-08 | Temporary access exceptions | P1 |
| PAC-09 | Full network-level internet pause | P1 |
| PAC-10 | Policy change notifications | P1 |

DNS-only controls cannot reliably enforce application screen-time limits, terminate existing connections or prevent all bypass techniques.

Full network restrictions require an active endpoint tunnel or compatible router integration.

## 8.4 Device Management

| ID | Requirement | Priority |
|---|---|---|
| DEV-01 | Register household devices | P0 |
| DEV-02 | Assign device names and profiles | P0 |
| DEV-03 | Generate unique DNS configurations | P0 |
| DEV-04 | Display last-seen device status | P0 |
| DEV-05 | Revoke device configurations | P0 |
| DEV-06 | QR-code onboarding where supported | P0 |
| DEV-07 | Automated device discovery | P2 |
| DEV-08 | Device security posture assessment | P2 |
| DEV-09 | IoT device classification | P2 |

## 8.5 Secure Internet Access

| ID | Requirement | Priority |
|---|---|---|
| SIA-01 | WireGuard-based encrypted connectivity | P1 |
| SIA-02 | Cloud security gateway selection | P1 |
| SIA-03 | Automatic tunnel reconnection | P1 |
| SIA-04 | Configurable split tunnelling | P1 |
| SIA-05 | VPN kill switch on supported platforms | P1 |
| SIA-06 | DNS and IPv6 leak protection | P1 |
| SIA-07 | Public Wi-Fi protection | P1 |
| SIA-08 | Gateway failover | P1 |
| SIA-09 | Automatic gateway latency optimization | P2 |

The system must clearly display whether protection is active, degraded, disconnected or intentionally disabled.

## 8.6 Firewall as a Service

| ID | Requirement | Priority |
|---|---|---|
| FW-01 | Stateful cloud firewall | P1 |
| FW-02 | Outbound IP reputation filtering | P1 |
| FW-03 | Port and protocol policies | P1 |
| FW-04 | Default-deny unsolicited inbound connectivity | P1 |
| FW-05 | Connection rate limiting | P1 |
| FW-06 | Tenant-specific firewall policies | P1 |
| FW-07 | Network intrusion detection | P2 |
| FW-08 | Network intrusion prevention | P2 |
| FW-09 | Geographic IP restrictions | P2 |
| FW-10 | Advanced network threat analytics | P2 |

Firewall policies apply only to traffic routed through the cloud security gateway.

## 8.7 Zero Trust Network Access

| ID | Requirement | Priority |
|---|---|---|
| ZTA-01 | Secure remote access to household resources | P2 |
| ZTA-02 | Identity-based resource authorization | P2 |
| ZTA-03 | Device-level access policies | P2 |
| ZTA-04 | Private network connectivity | P2 |
| ZTA-05 | Access without public inbound port forwarding | P2 |
| ZTA-06 | Secure NAS access | P2 |
| ZTA-07 | Home Assistant integration | P2 |
| ZTA-08 | Session and credential revocation | P2 |
| ZTA-09 | Device posture-based authorization | Future |

## 8.8 Security Dashboard and Reporting

| ID | Requirement | Priority |
|---|---|---|
| DSH-01 | Household security overview | P0 |
| DSH-02 | Blocked DNS request statistics | P0 |
| DSH-03 | Registered device overview | P0 |
| DSH-04 | Security profile management | P0 |
| DSH-05 | Protection status indicators | P0 |
| DSH-06 | Weekly security summary | P0 |
| DSH-07 | Security event notifications | P1 |
| DSH-08 | Network traffic statistics | P1 |
| DSH-09 | Household security recommendations | P2 |
| DSH-10 | Exportable privacy-controlled reports | P2 |

Reports shall distinguish blocked requests from confirmed cybersecurity incidents. A blocked advertisement must not be presented as an attack prevented.

## 8.9 Subscription and Billing

| ID | Requirement | Priority |
|---|---|---|
| BIL-01 | Free subscription tier | P0 |
| BIL-02 | Monthly paid subscriptions | P0 |
| BIL-03 | Annual paid subscriptions | P0 |
| BIL-04 | Subscription upgrades and downgrades | P0 |
| BIL-05 | Secure payment processing | P0 |
| BIL-06 | Invoices and billing history | P0 |
| BIL-07 | Device and usage entitlement enforcement | P0 |
| BIL-08 | Self-service subscription cancellation | P0 |
| BIL-09 | Promotional codes | P1 |
| BIL-10 | ISP subscription provisioning | P2 |
| BIL-11 | Partner revenue-sharing reports | P2 |

# 9. Customer Experience

## 9.1 Customer Onboarding

1. Customer creates an account.
2. Customer creates a household.
3. Customer selects a security profile.
4. Customer registers their first device.
5. Platform generates the appropriate configuration.
6. Customer installs or activates the configuration.
7. Platform verifies connectivity.
8. Dashboard displays active protection.
9. Customer optionally invites household members.
10. Customer adds a compatible router for broader home coverage.

Target onboarding duration: less than five minutes for a supported individual device.

## 9.2 Default Security Profiles

| Profile | Configuration |
|---|---|
| Essential | Malware and phishing protection |
| Privacy | Essential plus tracker blocking |
| Family | Essential plus age-appropriate content filtering |
| Child | Restrictive content policies and schedules |
| Study | Configurable entertainment and social media restrictions |
| Custom | User-defined filtering policies |

## 9.3 Dashboard Navigation

- Overview
- Devices
- Family
- Security policies
- Secure internet
- Private access
- Security activity
- Subscription
- Settings
- Support

Features not included in the active subscription shall be clearly identified.

# 10. Subscription Strategy

The following prices are initial commercial hypotheses and require customer research and unit economics validation.

| Feature | Free | Family | Premium |
|---|---:|---:|---:|
| Monthly price | CHF 0 | CHF 5.90 | CHF 9.90 |
| Device entitlement | 3 | 10 | 25 |
| Secure DNS | Yes | Yes | Yes |
| Malware blocking | Yes | Yes | Yes |
| Phishing protection | Yes | Yes | Yes |
| Advertisement blocking | Basic | Advanced | Advanced |
| Parental controls | Limited | Yes | Yes |
| Custom policies | Limited | Yes | Yes |
| Security reports | Basic | Advanced | Advanced |
| Secure VPN | No | Phase 2 | Phase 2 |
| Cloud firewall | No | Basic, Phase 2 | Advanced, Phase 2 |
| IDS/IPS | No | No | Phase 3 |
| Zero Trust access | No | No | Phase 3 |
| IoT protection | DNS only | DNS only | Advanced, Phase 3 |
| Support | Self-service | Standard | Priority |

VPN bandwidth entitlements and fair-use policies must be defined using actual infrastructure costs before launch.

Future capabilities shall not be marketed as currently available features.

# 11. Technical Architecture

## 11.1 Architecture Principles

- Open-source-first implementation.
- Separation of control plane and data plane.
- API-first service design.
- Multi-tenant security isolation.
- Stateless services wherever practical.
- Regional deployment architecture.
- Infrastructure as code.
- Automated scaling and recovery.
- Privacy by design.
- Vendor portability.

## 11.2 Control Plane

The control plane shall manage:

- Customer identities.
- Household tenants.
- Device registrations.
- Subscription entitlements.
- Security policy authoring.
- Policy distribution.
- Gateway orchestration.
- Threat intelligence distribution.
- Reporting.
- Billing.
- Partner administration.

The control plane shall not be required to process every individual network packet or DNS query.

## 11.3 Data Plane

Regional cloud security gateways shall provide:

- DNS resolution.
- DNS policy enforcement.
- WireGuard tunnel termination.
- Firewall enforcement.
- Network traffic forwarding.
- Intrusion detection and prevention.
- Secure internet egress.
- Aggregated security telemetry.

Gateways must continue enforcing the last valid policy during temporary control-plane outages.

## 11.4 Tenant Isolation

Each household shall be represented as an independent tenant.

Hierarchy:

Platform → Partner (optional) → Household → Member → Device → Security profile

Tenant isolation must be enforced across:

- Database queries.
- API authorization.
- Network routing.
- DNS policy evaluation.
- Security logs.
- Billing.
- Administrative interfaces.
- Reporting.

Cross-tenant network access is prohibited by default.

# 12. Proposed Open-Source Technology Stack

| Layer | Proposed technology |
|---|---|
| Frontend | Next.js / React |
| Mobile applications | Flutter with native networking integrations |
| Backend APIs | Go |
| API gateway | Envoy / Traefik |
| Identity management | Keycloak |
| Database | PostgreSQL |
| Cache | Valkey |
| DNS load balancing | PowerDNS dnsdist |
| Recursive DNS | PowerDNS Recursor |
| Alternative DNS implementation | RethinkDNS |
| VPN connectivity | WireGuard |
| Zero Trust networking | NetBird |
| Cloud firewall | Linux nftables |
| Secure web proxy | Squid / E2guardian |
| Network IDS/IPS | Suricata |
| Threat intelligence management | MISP |
| Additional reputation intelligence | CrowdSec |
| Policy evaluation | Open Policy Agent |
| Analytics | ClickHouse |
| Metrics | Prometheus |
| Visualization | Grafana |
| Application logging | Loki |
| Secrets management | OpenBao |
| Container orchestration | K3s / Kubernetes |
| Infrastructure as code | OpenTofu |
| Continuous deployment | Argo CD |
| Router integration | OpenWrt |

Final technology selection shall follow proof-of-concept testing, security evaluation, performance benchmarking and software license review.

Open-source components provide building blocks. Commercial multi-tenancy, household policy management, device provisioning and billing integration must be developed as platform capabilities.

# 13. Infrastructure Strategy

## 13.1 Initial Deployment

- Two independent DNS serving environments.
- Initial Swiss or nearby European hosting.
- Redundant encrypted DNS endpoints.
- Managed or replicated PostgreSQL.
- Separate development, staging and production environments.
- Centralized monitoring and alerting.
- Automated backups.
- DDoS mitigation and abuse protection.

## 13.2 Expansion Strategy

Proposed security gateway locations:

- Zurich.
- Frankfurt.
- Amsterdam.
- London.
- Paris.
- Stockholm.
- North America, subject to demand.
- Asia-Pacific, subject to demand.

Locations shall be selected based on customer distribution, latency, jurisdiction, infrastructure availability and bandwidth pricing.

# 14. Non-Functional Requirements

| ID | Metric | Initial production target |
|---|---|---|
| NFR-01 | DNS availability | 99.95% monthly |
| NFR-02 | Management portal availability | 99.9% monthly |
| NFR-03 | Cached DNS service processing | p95 below 10 ms |
| NFR-04 | DNS latency in supported launch region | p95 below 50 ms under defined test conditions |
| NFR-05 | API response time | p95 below 300 ms |
| NFR-06 | Policy propagation | p95 below 10 seconds |
| NFR-07 | Device onboarding | Below 5 minutes |
| NFR-08 | VPN gateway availability | 99.95%, Phase 2 |
| NFR-09 | Initial scalability validation | 10,000 households |
| NFR-10 | Capacity architecture objective | 100,000 households |
| NFR-11 | Recovery time objective | Below 60 minutes |
| NFR-12 | Recovery point objective | Below 15 minutes |
| NFR-13 | Mobile battery overhead | Below 5 percentage points per day in defined tests |
| NFR-14 | Tenant isolation | Zero unauthorized cross-tenant access |
| NFR-15 | Accessibility | WCAG 2.2 AA target |
| NFR-16 | Localization | English and German initially; French and Italian thereafter |

These are proposed engineering targets, not contractual service-level guarantees.

# 15. Security Requirements

The platform shall implement:

- TLS 1.2 or newer for supported service endpoints, preferring TLS 1.3.
- Encryption of sensitive data at rest.
- Strong administrative authentication.
- Least-privilege access.
- Short-lived administrative credentials.
- Secure secret and encryption-key management.
- Software dependency scanning.
- Container vulnerability scanning.
- Software Bill of Materials generation.
- Signed production releases.
- Centralized administrative audit logging.
- Automated security patching procedures.
- Abuse prevention and rate limiting.
- Independent penetration testing before general availability.
- Tested incident response procedures.
- Vulnerability disclosure mechanisms.

All privileged administrative accounts must use MFA.

Unresolved critical security vulnerabilities shall block production release.

# 16. Privacy and Regulatory Requirements

HomeShield Cloud shall operate as a privacy-first service.

## 16.1 Privacy Principles

- No sale of customer browsing data.
- No advertising based on browsing history.
- No TLS interception by default.
- No collection of packet payloads by default.
- No persistent raw DNS query history by default.
- Aggregate security analytics wherever possible.
- Explicit customer controls over optional diagnostic logging.
- Age-appropriate protections for children.
- Transparent data retention policies.
- Documented customer data export and deletion processes.

## 16.2 Proposed Data Retention

| Data category | Default retention |
|---|---|
| Raw DNS query history | Disabled |
| Optional DNS diagnostic logs | Up to 24 hours |
| Aggregated security statistics | 90 days |
| Security event metadata | 30 days |
| Administrative audit logs | 180 days |
| Deleted account operational data | Removal within 30 days |
| Encrypted backup expiry | Within 90 days |
| Billing records | Applicable statutory retention |

Retention exceptions must be documented and justified.

## 16.3 Regulatory Considerations

- Swiss Federal Act on Data Protection.
- Swiss Data Protection Ordinance.
- EU GDPR where applicable.
- Relevant requirements for processing children's data.
- Cross-border data transfer requirements.
- Consumer protection and subscription regulations.
- Applicable telecommunications and cybersecurity obligations.

A formal legal and privacy assessment shall be completed before commercial launch. A data protection impact assessment shall be conducted where required by the nature and risk of processing.

# 17. Open-Source Licensing Strategy

The platform shall maintain a complete inventory of third-party software components, dependencies, licenses and modifications.

Requirements include:

- Review of GPL, AGPL, MPL, Apache, BSD and other applicable licenses.
- Compliance with relevant source-code disclosure obligations.
- Preservation of required copyright notices.
- Review of commercial redistribution rights.
- Review of threat intelligence and domain categorization licenses.
- Separate assessment of trademarks and white-label rights.
- Review of source-available and enterprise-only features.
- Automated license compliance scanning.

The commercial SaaS management layer may remain proprietary where compatible with the selected components and applicable licenses.

No component shall be adopted solely because its source code is publicly accessible.

# 18. MVP Definition

## 18.1 MVP Objective

Validate consumer demand for a subscription-based household internet security service before undertaking bandwidth-intensive full SASE deployment.

## 18.2 MVP Features

- Account registration and authentication.
- Household creation.
- Secure DNS over HTTPS and TLS.
- Malware and phishing domain filtering.
- Advertisement and tracker blocking.
- Parental content filtering.
- Custom security policies.
- Per-device configurations.
- Security dashboard.
- Aggregate security reports.
- Free and paid subscriptions.
- Self-service billing.
- Guided router configuration.
- Customer support.
- Platform administration.

## 18.3 Supported Platforms

| Platform | Initial deployment method |
|---|---|
| Windows | Supported encrypted DNS configuration |
| macOS | DNS configuration profile or supported settings |
| iOS | DNS configuration profile |
| Android | Private DNS using DoT |
| Linux | Supported DNS resolver configuration |
| OpenWrt routers | Guided router-level DNS configuration |
| Other routers | Compatibility-dependent configuration |
| Smart TVs and IoT | Protection through compatible router |

Native VPN applications and advanced router integrations are deferred until Phase 2.

# 19. MVP Acceptance Criteria

The MVP shall be considered ready for controlled commercial launch when:

| Test area | Acceptance criterion |
|---|---|
| Registration | Customers can independently create accounts |
| Onboarding | At least 80% of usability-test participants activate protection within five minutes |
| DNS filtering | All deterministic test domains receive expected policy responses |
| Tenant isolation | No unauthorized access or cross-tenant policy leakage |
| Policy updates | 95% propagate within ten seconds |
| Availability | DNS availability meets target over a 30-day observation period |
| Device revocation | Revoked configurations are rejected within defined propagation limits |
| Privacy | Raw DNS history is disabled by default |
| Billing | Signup, renewal, upgrade and cancellation pass end-to-end testing |
| Reliability | Resolver failover and backup restoration successfully tested |
| Capacity | Load testing validates 10,000 household-equivalent workloads |
| Security | No unresolved critical or high-risk release-blocking findings |
| Compliance | Required privacy and software licensing reviews completed |
| Support | Customer documentation and operational runbooks are available |

Threat filtering shall also be evaluated against independently maintained malicious and benign domain test sets, including false-positive measurements.

# 20. Product Roadmap

## Phase 1 — DNS Security SaaS

Indicative duration: Months 1–4.

Deliverables:

- Cloud DNS infrastructure.
- Multi-tenant backend.
- Household dashboard.
- Secure DNS onboarding.
- Threat filtering.
- Parental controls.
- Subscription management.
- Initial paid pilot.

## Phase 2 — Secure Internet Access

Indicative duration: Months 5–8.

Deliverables:

- WireGuard cloud gateways.
- Native mobile applications.
- Desktop connectivity.
- Cloud firewall.
- Encrypted internet connectivity.
- Gateway failover.
- Network-level policies.
- Bandwidth entitlement management.

## Phase 3 — Consumer SASE

Indicative duration: Months 9–12.

Deliverables:

- Zero Trust Network Access.
- Network intrusion prevention.
- Home network connectors.
- Smart home security.
- Advanced router integrations.
- Regional security gateways.
- Advanced security reporting.

## Phase 4 — ISP and White-label Platform

Indicative duration: Months 13–18.

Deliverables:

- Partner administration portal.
- Multi-level tenant hierarchy.
- Custom branding.
- Partner provisioning APIs.
- Bulk customer activation.
- Partner billing integration.
- Revenue-sharing reports.
- ISP-specific service deployment options.

All timelines are planning assumptions subject to engineering capacity, customer feedback and security validation.

# 21. Business Model

## 21.1 Direct-to-Consumer

- Monthly subscriptions.
- Discounted annual subscriptions.
- Premium family security packages.
- Optional additional device entitlements.
- Optional higher VPN bandwidth entitlements.

## 21.2 Business-to-Business-to-Consumer

- ISP wholesale subscriptions.
- White-label licensing.
- Per-active-household pricing.
- Premium security bundles.
- Revenue-sharing agreements.
- Dedicated regional gateway deployments.

## 21.3 Distribution Channels

- Direct website subscriptions.
- Mobile application stores.
- Broadband provider partnerships.
- Telecommunications providers.
- Router manufacturers.
- Managed service providers.
- Consumer electronics retailers.

# 22. Key Performance Indicators

| KPI | Initial target |
|---|---:|
| Registered households in year one | 10,000 |
| Free-to-paid conversion | 15–20% |
| Device activation completion | Above 80% |
| Average monthly paid revenue | CHF 7.50+ |
| Paid monthly household churn | Below 3% |
| Net Promoter Score | Above 40 |
| Customer acquisition payback | Below 12 months |
| Gross margin | Above 70% |
| DNS availability | 99.95% |
| Customer satisfaction | Above 90% |
| Confirmed cross-tenant security incidents | 0 |

These are initial business hypotheses and require validation through actual customer cohorts.

# 23. Operational Requirements

- Continuous automated infrastructure monitoring.
- On-call procedures for critical incidents.
- Public service status page.
- Automated infrastructure recovery.
- Threat intelligence feed health monitoring.
- Capacity and bandwidth forecasting.
- Customer support ticket management.
- False-positive reporting and remediation.
- Automated certificate renewal.
- Documented disaster recovery procedures.
- DDoS and service abuse response.
- Regular security and dependency updates.

# 24. Risks and Mitigation

| Risk | Impact | Mitigation |
|---|---|---|
| High VPN bandwidth costs | High | Fair-use limits and regional cost optimization |
| Tenant isolation failure | Critical | Isolation testing and deny-by-default design |
| DNS filtering bypass | High | Clear limitations and optional managed tunnels |
| Excessive false positives | High | Feed validation, allowlists and remediation |
| Open-source license violations | High | Legal review, SBOM and automated scanning |
| Customer privacy concerns | High | Data minimization and transparent controls |
| DNS or gateway outages | High | Redundancy and automated failover |
| Mobile OS restrictions | High | Native integrations and compatibility testing |
| Free-tier abuse | High | Rate limits and service entitlements |
| Gateway IP reputation problems | High | Abuse monitoring and egress management |
| Customer acquisition costs | High | ISP distribution and referrals |
| Technical complexity | High | Phased implementation and limited MVP scope |
| Dependency vulnerabilities | High | Continuous scanning and patching |
| Children's data exposure | Critical | Privacy-first profiles and restricted access |

# 25. Initial Engineering Team

| Role | Proposed allocation |
|---|---:|
| Product manager | 1 |
| Solution/security architect | 1 |
| Backend engineers | 2 |
| Frontend engineer | 1 |
| DevSecOps/SRE engineer | 1 |
| QA automation engineer | 1 |
| UX/UI designer | 0.5 |
| Privacy and legal specialists | Fractional |
| Mobile engineers | Phase 2 |

The proposed MVP team represents approximately 7.5 full-time-equivalent roles, excluding fractional legal and privacy support.

# 26. Launch Strategy

## Stage 1 — Internal Alpha

- 10–25 test households.
- DNS performance validation.
- Security policy validation.
- Tenant isolation testing.
- Initial usability testing.

## Stage 2 — Private Beta

- 100–500 households.
- Real-world compatibility testing.
- Customer feedback collection.
- False-positive measurement.
- Infrastructure cost validation.

## Stage 3 — Paid Pilot

- 500–1,000 households.
- Subscription conversion measurement.
- Customer retention analysis.
- Billing and support validation.
- Unit economics assessment.

## Stage 4 — General Availability

- Public customer registration.
- Production support procedures.
- Marketing and referral programs.
- Validated production security and reliability.
- Initial ISP partnership discussions.

# 27. Open Product Decisions

The following decisions require validation before implementation:

1. Whether the product's custom management platform will be proprietary, open core or fully open source.
2. Initial cloud infrastructure provider and Swiss hosting requirements.
3. Final DNS resolver architecture.
4. Commercially permitted threat intelligence and categorization feeds.
5. VPN bandwidth limits and fair-use terms.
6. Supported router models and minimum firmware versions.
7. Initial subscription pricing.
8. App-store distribution and payment strategy.
9. Exact privacy and data retention commitments.
10. Direct-to-consumer versus ISP-first go-to-market strategy.
11. Product branding, domain and trademark availability.
12. Funding and engineering resource commitments.

# 28. Product Success Definition

HomeShield Cloud will be considered commercially validated when it demonstrates:

- Simple customer onboarding.
- Reliable and measurable internet security enforcement.
- Sustainable subscription revenue.
- Positive contribution margins.
- Strong customer retention.
- Robust tenant isolation.
- Transparent customer privacy controls.
- Scalable regional deployment.
- Commercially viable ISP integration.

# 29. Strategic Conclusion

HomeShield Cloud shall initially establish itself as a consumer DNS security SaaS platform and progressively evolve into a comprehensive household SASE service.

The long-term objective is to become a cloud-delivered cybersecurity platform for residential broadband and mobile subscribers, combining consumer simplicity with enterprise-grade security architecture.

The preferred approach is to validate demand and unit economics before investing heavily in full network traffic processing and global security infrastructure.

**Product principle: Enterprise-grade security. Consumer-grade simplicity. Privacy by design.**
