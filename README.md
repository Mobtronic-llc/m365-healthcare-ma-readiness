# M365 & Entra ID Healthcare M&A Pre-Close Readiness Kit

**Published by [Mobtronic LLC](https://mobtronic.org)** — US healthcare M&A IT integration, Microsoft Entra ID consolidation, and private on-premise AI engineering.

A zero-dependency, read-only external discovery toolkit (`Python 3` + `PowerShell`) for **PE Operating Partners, Healthcare CIOs, COOs, and M&A IT Integration Leads** evaluating acquired medical groups, DSOs, MSOs, behavioral health platforms, and ambulatory surgery centers (ASCs) before Day-1 cutover.

---

## What It Checks (100% Read-Only, Zero Credentials Required)

1. **Microsoft Entra ID Tenant Discovery (`openid-configuration`):** Resolves `https://login.microsoftonline.com/<domain>/v2.0/.well-known/openid-configuration` to detect active Entra tenants and extract tenant UUIDs before signing Transition Services Agreements (TSAs).
2. **Federation Posture (`GetUserRealm.srf`):** Distinguishes `Managed` vs. `Federated` namespaces (ADFS, Okta, Ping, or legacy third-party IdPs) that commonly trigger clinician SSO lockouts during domain moves.
3. **Mail Platform & External Gateway Separation (`MX`):** Separates underlying mail platform (`Microsoft 365`, `Google Workspace`, `Other / Self-Hosted`, `Unclassified`) from external Secure Email Gateways (`Proofpoint`, `Mimecast`, `Cisco Secure Email`, `Barracuda`) so gateway-fronted clinics are never misclassified.
4. **RFC 7208 SPF 10-DNS-Lookup Budget Audit:** Walks `include:`, `redirect=`, `a`, `mx`, `ptr`, and `exists:` mechanisms recursively (with loop protection) to catch `PermError` mail bounce traps before adding parent-tenant M&A coexistence rules.
5. **DMARC Enforcement (`_dmarc.<domain>`):** Identifies `not published`, `p=none`, partial `pct`, `p=quarantine`, and `p=reject` posture to surface business email compromise (BEC) and payer-diversion exposure during announced deals.
6. **HIPAA `45 CFR § 164.312` Technical Safeguard Risk Scorecard:** Outputs JSON or Markdown reports mapping each observable finding to Access Control (`§ 164.312(a)(1)`), Audit Controls (`§ 164.312(b)`), Authentication (`§ 164.312(d)`), and Transmission Security (`§ 164.312(e)(1)`).

> **Scope & Compliance Notice:** This read-only diagnostic assists technical discovery and pre-close risk identification aligned with 45 CFR § 164.312 technical safeguard areas. It does not certify, ensure, or guarantee organizational HIPAA compliance, which requires full administrative, physical, legal, and operational governance.

---

## Quick Start

### Python 3 (Zero External Dependencies)

```bash
# Audit one or more clinic domains to Markdown
python3 m365_ma_audit.py acquired-clinic.org partner-dental.com

# Export structured JSON for M&A deal rooms or BI ingestion
python3 m365_ma_audit.py --domains-file clinics.txt --format json --output readiness-report.json

# Run offline deterministic unit tests
python3 -m unittest test_m365_ma_audit.py -v
```

### PowerShell (Windows / PowerShell 7)

```powershell
./Test-ClinicTenantReadiness.ps1 -Domains acquired-clinic.org, partner-dental.com -OutputFormat Table
./Test-ClinicTenantReadiness.ps1 -Domains acquired-clinic.org -OutputFormat Json
```

---

## Why External Discovery First?

During clinic roll-ups, IT teams frequently receive authenticated admin credentials **after** legal close—leaving days to untangle Entra ID UPN collisions, ADFS relying-party trusts, Proofpoint/Mimecast smart hosts, and EHR/e-fax relays. Running read-only external discovery before close surfaces Day-1 cutover blockers immediately without touching the target network.

---

## Companion Resources from Mobtronic LLC

- **Fixed-Scope M365 & Active Directory Consolidation Readiness ($5,500 · 2 Weeks):** [mobtronic.org/packages/m365-ad-consolidation-readiness](https://mobtronic.org/packages/m365-ad-consolidation-readiness)
- **47-Point Post-Acquisition Healthcare IT Checklist:** [mobtronic.org/checklist](https://mobtronic.org/checklist)
- **Public Healthcare M&A DNS & DMARC Benchmarks:** [mobtronic.org/benchmarks](https://mobtronic.org/benchmarks)

## License

MIT License — Copyright (c) 2026 Mobtronic LLC. See [LICENSE](LICENSE).
