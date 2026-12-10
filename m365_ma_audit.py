#!/usr/bin/env python3
"""
Mobtronic LLC — Healthcare M&A Microsoft 365 & Entra ID Pre-Close Readiness CLI.

Zero-dependency Python 3 stdlib read-only diagnostic tool for pre-close and Day-1
post-acquisition IT due diligence across healthcare clinics, DSOs, MSOs,
behavioral health groups, and ambulatory surgery centers (ASCs).

Checks performed per target domain (100% read-only public endpoints & DNS):
  1. Microsoft Entra ID OpenID Connect discovery (tenant UUID + cloud instance)
  2. Microsoft Entra GetUserRealm.srf federation posture (Managed vs Federated)
  3. MX mail platform classification & external Secure Email Gateway (SEG) detection
  4. RFC 7208 SPF 10-DNS-lookup budget audit (with recursive include traversal)
  5. DMARC enforcement policy (_dmarc.<domain>) audit
  6. Day-1 integration risk scorecard mapped to HIPAA 45 CFR § 164.312 controls

Notice: This tool assists technical discovery and pre-close risk identification.
It does not guarantee or certify organizational HIPAA compliance.

Canonical references:
  - https://mobtronic.org/packages/m365-ad-consolidation-readiness
  - https://mobtronic.org/checklist
  - https://mobtronic.org/benchmarks

License: MIT (Copyright (c) 2026 Mobtronic LLC)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"
USER_AGENT = "Mobtronic-M365-MA-Readiness/1.0 (+https://mobtronic.org)"

CANONICAL_LINKS = {
    "readiness_package": "https://mobtronic.org/packages/m365-ad-consolidation-readiness",
    "ma_checklist": "https://mobtronic.org/checklist",
    "dns_benchmarks": "https://mobtronic.org/benchmarks",
    "organization": "https://mobtronic.org",
}

COMPLIANCE_DISCLAIMER = (
    "This read-only diagnostic maps observable DNS and Entra ID posture to "
    "technical safeguard areas under 45 CFR § 164.312 to support pre-close IT "
    "due diligence. It does not certify, ensure, or guarantee organizational "
    "HIPAA compliance, which requires full administrative, physical, legal, "
    "and operational governance."
)

# DNS record type codes (RFC 1035)
DNS_QTYPE_MX = 15
DNS_QTYPE_TXT = 16

UUID_RX = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
DOMAIN_RX = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class EntraDiscovery:
    has_entra_tenant: bool = False
    tenant_id: Optional[str] = None
    issuer: Optional[str] = None
    namespace_type: str = "Unknown"  # Managed | Federated | Unknown
    federation_brand_name: Optional[str] = None
    cloud_instance: Optional[str] = None
    auth_url: Optional[str] = None
    federation_protocol: Optional[str] = None
    errors: List[str] = field(default_factory=list)


@dataclass
class MailPosture:
    mx_records: List[str] = field(default_factory=list)
    email_platform: str = "Unclassified"  # Microsoft 365 | Google Workspace | Other / Self-Hosted | Unclassified
    email_gateway: str = "None detected"  # Proofpoint | Mimecast | Cisco Secure Email | Barracuda | None detected
    errors: List[str] = field(default_factory=list)


@dataclass
class SpfAudit:
    present: bool = False
    raw_record: Optional[str] = None
    dns_lookup_count: int = 0
    exceeds_rfc7208_limit: bool = False
    near_limit: bool = False
    all_qualifier: Optional[str] = None  # -all | ~all | ?all | +all | None
    mechanisms_counted: List[str] = field(default_factory=list)
    included_domains: List[str] = field(default_factory=list)
    multiple_spf_records: bool = False
    errors: List[str] = field(default_factory=list)


@dataclass
class DmarcAudit:
    present: bool = False
    raw_record: Optional[str] = None
    policy: str = "not published"  # reject | quarantine | none | not published | invalid
    subdomain_policy: Optional[str] = None
    pct: int = 100
    rua_present: bool = False
    enforced: bool = False
    errors: List[str] = field(default_factory=list)


@dataclass
class RiskFinding:
    code: str
    severity: str  # HIGH | MEDIUM | LOW | INFO
    title: str
    hipaa_reference: str
    detail: str
    remediation: str


@dataclass
class DomainAuditReport:
    domain: str
    audited_at_utc: str
    entra: EntraDiscovery
    mail: MailPosture
    spf: SpfAudit
    dmarc: DmarcAudit
    risk_score: int  # 0 (lowest observable risk) .. 100 (highest observable risk)
    risk_tier: str  # LOW | MODERATE | ELEVATED | CRITICAL
    findings: List[RiskFinding] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Pure-Python minimal RFC 1035 DNS client (zero external dependencies)
# ---------------------------------------------------------------------------

def _encode_dns_name(name: str) -> bytes:
    parts = [p for p in name.strip(".").split(".") if p]
    out = bytearray()
    for part in parts:
        b = part.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    orig_offset = offset
    seen_offsets = set()
    while offset < len(packet):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_offset = offset + 2
                jumped = True
            offset = pointer
            continue
        offset += 1
        labels.append(packet[offset : offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (orig_offset if jumped else offset)


def _query_dns_udp(
    qname: str,
    qtype: int,
    nameservers: Sequence[str] = ("1.1.1.1", "8.8.8.8"),
    timeout: float = 4.0,
) -> List[str]:
    txid = random.randint(0, 65535)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    query = header + question

    last_err: Optional[Exception] = None
    for ns in nameservers:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            try:
                sock.sendto(query, (ns, 53))
                data, _ = sock.recvfrom(4096)
            finally:
                sock.close()
            return _parse_dns_response(data, qtype)
        except Exception as exc:
            last_err = exc
            continue
    if last_err is not None:
        raise last_err
    return []


def _parse_dns_response(packet: bytes, expected_qtype: int) -> List[str]:
    if len(packet) < 12:
        return []
    _, _, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(packet, offset)
        offset += 4
    results: List[Tuple[int, str]] = []
    txt_results: List[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        _, offset = _decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata_end = offset + rdlength
        if rdata_end > len(packet):
            break
        if rtype == expected_qtype == DNS_QTYPE_MX and rdlength >= 3:
            pref = struct.unpack("!H", packet[offset : offset + 2])[0]
            exchange, _ = _decode_dns_name(packet, offset + 2)
            results.append((pref, exchange.rstrip(".").lower()))
        elif rtype == expected_qtype == DNS_QTYPE_TXT:
            pos = offset
            chunks: List[str] = []
            while pos < rdata_end:
                slen = packet[pos]
                pos += 1
                chunks.append(packet[pos : pos + slen].decode("utf-8", "replace"))
                pos += slen
            txt_results.append("".join(chunks))
        offset = rdata_end
    if expected_qtype == DNS_QTYPE_MX:
        results.sort(key=lambda item: (item[0], item[1]))
        return [host for _, host in results]
    return txt_results


def _query_dns_dig(qname: str, rtype: str, timeout: float = 4.0) -> List[str]:
    proc = subprocess.run(
        ["dig", "+short", f"+time={max(1, int(timeout))}", "+tries=1", qname, rtype],
        capture_output=True,
        text=True,
        timeout=timeout + 2,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"dig failed ({proc.returncode})")
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if rtype.upper() == "MX":
        parsed: List[Tuple[int, str]] = []
        for ln in lines:
            parts = ln.split()
            if len(parts) >= 2 and parts[0].isdigit():
                parsed.append((int(parts[0]), parts[1].rstrip(".").lower()))
        parsed.sort(key=lambda item: (item[0], item[1]))
        return [host for _, host in parsed]
    cleaned: List[str] = []
    for ln in lines:
        # Join adjacent quoted TXT segments returned by dig
        segments = re.findall(r'"([^"]*)"', ln)
        cleaned.append("".join(segments) if segments else ln.strip('"'))
    return cleaned


def default_dns_resolver(qname: str, rtype: str, timeout: float = 4.0) -> List[str]:
    """Resolve MX or TXT records via dig if present, falling back to pure-Python UDP DNS."""
    rtype_u = rtype.upper()
    try:
        return _query_dns_dig(qname, rtype_u, timeout=timeout)
    except Exception:
        qtype = DNS_QTYPE_MX if rtype_u == "MX" else DNS_QTYPE_TXT
        return _query_dns_udp(qname, qtype, timeout=timeout)


def default_http_get_json(url: str, timeout: float = 6.0) -> Tuple[int, Optional[dict]]:
    """Perform a read-only HTTPS GET and return (status_code, parsed_json_or_None)."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return int(resp.status), json.loads(body)
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read().decode("utf-8", "replace")
            parsed = json.loads(body) if body.strip().startswith("{") else None
        except Exception:
            parsed = None
        return int(exc.code), parsed


# ---------------------------------------------------------------------------
# Pure analysis & classification functions
# ---------------------------------------------------------------------------

def normalize_domain(raw: str) -> str:
    s = raw.strip().lower()
    if "://" in s:
        s = urllib.parse.urlparse(s).hostname or ""
    s = s.split("/")[0].split(":")[0].strip(".")
    if s.startswith("www."):
        s = s[4:]
    if not DOMAIN_RX.match(s):
        raise ValueError(f"Invalid domain: {raw!r}")
    return s


def audit_entra_id(
    domain: str,
    http_get_json: Callable[[str, float], Tuple[int, Optional[dict]]] = default_http_get_json,
    timeout: float = 6.0,
) -> EntraDiscovery:
    result = EntraDiscovery()

    # 1. OpenID Connect metadata discovery (tenant UUID)
    oidc_url = (
        f"https://login.microsoftonline.com/{urllib.parse.quote(domain)}"
        "/v2.0/.well-known/openid-configuration"
    )
    try:
        status, data = http_get_json(oidc_url, timeout)
        if status == 200 and isinstance(data, dict):
            issuer = str(data.get("issuer") or "")
            token_ep = str(data.get("token_endpoint") or "")
            match = UUID_RX.search(issuer) or UUID_RX.search(token_ep)
            if match:
                result.has_entra_tenant = True
                result.tenant_id = match.group(0).lower()
                result.issuer = issuer or None
        elif status not in (400, 404):
            result.errors.append(f"OpenID discovery HTTP {status}")
    except Exception as exc:
        result.errors.append(f"OpenID discovery error: {exc}")

    # 2. GetUserRealm.srf federation posture
    realm_url = (
        "https://login.microsoftonline.com/getuserrealm.srf?"
        + urllib.parse.urlencode({"login": f"probe@{domain}", "json": "1"})
    )
    try:
        status, data = http_get_json(realm_url, timeout)
        if status == 200 and isinstance(data, dict):
            ns_type = str(data.get("NameSpaceType") or "Unknown").strip()
            if ns_type in ("Managed", "Federated", "Unknown"):
                result.namespace_type = ns_type
            else:
                result.namespace_type = ns_type or "Unknown"
            if data.get("FederationBrandName"):
                result.federation_brand_name = str(data["FederationBrandName"]).strip()
            if data.get("CloudInstanceName"):
                result.cloud_instance = str(data["CloudInstanceName"]).strip()
            if data.get("AuthURL"):
                result.auth_url = str(data["AuthURL"]).strip()
            if data.get("FederationProtocol"):
                result.federation_protocol = str(data["FederationProtocol"]).strip()
            if result.namespace_type in ("Managed", "Federated"):
                result.has_entra_tenant = True
        else:
            result.errors.append(f"GetUserRealm HTTP {status}")
    except Exception as exc:
        result.errors.append(f"GetUserRealm error: {exc}")

    return result


def classify_mx_records(mx_records: Sequence[str], spf_raw: Optional[str] = None) -> Tuple[str, str]:
    """
    Classify (email_platform, email_gateway) separately.
    - email_platform: Microsoft 365 | Google Workspace | Other / Self-Hosted | Unclassified
    - email_gateway: Proofpoint | Mimecast | Cisco Secure Email | Barracuda | None detected
    """
    hosts = [h.rstrip(".").lower() for h in mx_records if h.strip()]
    joined_mx = " ".join(hosts)
    spf_l = (spf_raw or "").lower()

    gateway = "None detected"
    if any(tok in joined_mx for tok in ("pphosted.com", "ppe-hosted.com", "proofpoint")):
        gateway = "Proofpoint"
    elif "mimecast.com" in joined_mx:
        gateway = "Mimecast"
    elif any(tok in joined_mx for tok in ("iphmx.com", "cisco.com", "ironport")):
        gateway = "Cisco Secure Email"
    elif "barracudanetworks.com" in joined_mx or "ess.barracuda" in joined_mx:
        gateway = "Barracuda"

    if not hosts:
        return "Unclassified", gateway

    # Direct MX platform identification
    if any(tok in joined_mx for tok in ("mail.protection.outlook.com", "eo.outlook.com", "mx.microsoft")):
        return "Microsoft 365", gateway
    if any(tok in joined_mx for tok in ("aspmx.l.google.com", "googlemail.com", "smtp.google.com")):
        return "Google Workspace", gateway

    # If fronted by an external SEG, infer underlying platform only if SPF clearly indicates it;
    # otherwise mark Unclassified (never mislabel gateway-fronted domains as custom/self-hosted).
    if gateway != "None detected":
        has_m365 = "spf.protection.outlook.com" in spf_l
        has_gws = "_spf.google.com" in spf_l
        if has_m365 and not has_gws:
            return "Microsoft 365", gateway
        if has_gws and not has_m365:
            return "Google Workspace", gateway
        return "Unclassified", gateway

    return "Other / Self-Hosted", gateway


def audit_spf(
    domain: str,
    dns_resolver: Callable[[str, str, float], List[str]] = default_dns_resolver,
    timeout: float = 4.0,
    max_depth: int = 5,
) -> SpfAudit:
    audit = SpfAudit()
    try:
        txts = dns_resolver(domain, "TXT", timeout)
    except Exception as exc:
        audit.errors.append(f"TXT lookup error: {exc}")
        return audit

    spf_records = [t.strip() for t in txts if t.strip().lower().startswith("v=spf1")]
    if not spf_records:
        return audit

    audit.present = True
    audit.raw_record = spf_records[0]
    if len(spf_records) > 1:
        audit.multiple_spf_records = True

    visited = {domain.lower()}

    def _walk(curr_domain: str, record: str, depth: int) -> None:
        tokens = record.split()
        for tok in tokens[1:]:
            tl = tok.lower()
            if tl in ("-all", "~all", "?all", "+all", "all") and curr_domain == domain.lower():
                audit.all_qualifier = "+all" if tl == "all" else tl
                continue

            # Strip optional qualifier (+, -, ~, ?)
            bare = tl.lstrip("+-~?")

            if bare.startswith("include:"):
                target = bare.split(":", 1)[1].strip(".")
                audit.dns_lookup_count += 1
                audit.mechanisms_counted.append(f"{curr_domain} -> include:{target}")
                if target and target not in audit.included_domains:
                    audit.included_domains.append(target)
                if target and target not in visited and depth < max_depth and audit.dns_lookup_count <= 25:
                    visited.add(target)
                    try:
                        sub_txts = dns_resolver(target, "TXT", timeout)
                        sub_spf = [t.strip() for t in sub_txts if t.strip().lower().startswith("v=spf1")]
                        if sub_spf:
                            _walk(target, sub_spf[0], depth + 1)
                    except Exception as exc:
                        audit.errors.append(f"Nested SPF lookup error ({target}): {exc}")
            elif bare.startswith("redirect="):
                target = bare.split("=", 1)[1].strip(".")
                audit.dns_lookup_count += 1
                audit.mechanisms_counted.append(f"{curr_domain} -> redirect={target}")
                if target and target not in visited and depth < max_depth and audit.dns_lookup_count <= 25:
                    visited.add(target)
                    try:
                        sub_txts = dns_resolver(target, "TXT", timeout)
                        sub_spf = [t.strip() for t in sub_txts if t.strip().lower().startswith("v=spf1")]
                        if sub_spf:
                            _walk(target, sub_spf[0], depth + 1)
                    except Exception as exc:
                        audit.errors.append(f"SPF redirect lookup error ({target}): {exc}")
            elif bare == "a" or bare.startswith("a:") or bare.startswith("a/"):
                audit.dns_lookup_count += 1
                audit.mechanisms_counted.append(f"{curr_domain} -> {bare}")
            elif bare == "mx" or bare.startswith("mx:") or bare.startswith("mx/"):
                audit.dns_lookup_count += 1
                audit.mechanisms_counted.append(f"{curr_domain} -> {bare}")
            elif bare == "ptr" or bare.startswith("ptr:"):
                audit.dns_lookup_count += 1
                audit.mechanisms_counted.append(f"{curr_domain} -> {bare}")
            elif bare.startswith("exists:"):
                audit.dns_lookup_count += 1
                audit.mechanisms_counted.append(f"{curr_domain} -> {bare}")

    _walk(domain.lower(), audit.raw_record, 0)
    audit.exceeds_rfc7208_limit = audit.dns_lookup_count > 10
    audit.near_limit = 8 <= audit.dns_lookup_count <= 10
    return audit


def audit_dmarc(
    domain: str,
    dns_resolver: Callable[[str, str, float], List[str]] = default_dns_resolver,
    timeout: float = 4.0,
) -> DmarcAudit:
    audit = DmarcAudit()
    try:
        txts = dns_resolver(f"_dmarc.{domain}", "TXT", timeout)
    except Exception as exc:
        audit.errors.append(f"DMARC lookup error: {exc}")
        return audit

    dmarc_records = [t.strip() for t in txts if t.strip().lower().startswith("v=dmarc1")]
    if not dmarc_records:
        audit.policy = "not published"
        return audit

    raw = dmarc_records[0]
    audit.present = True
    audit.raw_record = raw

    tags: Dict[str, str] = {}
    for part in raw.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip().lower()

    p_val = tags.get("p", "")
    if p_val in ("reject", "quarantine", "none"):
        audit.policy = p_val
    else:
        audit.policy = "invalid"

    if "sp" in tags:
        audit.subdomain_policy = tags["sp"]

    if "pct" in tags:
        try:
            audit.pct = max(0, min(100, int(tags["pct"])))
        except ValueError:
            audit.pct = 100

    audit.rua_present = bool(tags.get("rua"))
    audit.enforced = audit.policy in ("reject", "quarantine") and audit.pct >= 100
    return audit


def evaluate_risks(
    entra: EntraDiscovery,
    mail: MailPosture,
    spf: SpfAudit,
    dmarc: DmarcAudit,
) -> Tuple[int, str, List[RiskFinding]]:
    findings: List[RiskFinding] = []
    score = 0

    # 1. Federated Identity (ADFS / Okta / Ping)
    if entra.namespace_type == "Federated":
        score += 25
        findings.append(
            RiskFinding(
                code="ENTRA_FEDERATED_IDP",
                severity="HIGH",
                title="Federated Entra ID namespace increases Day-1 cutover complexity",
                hipaa_reference="45 CFR § 164.312(a)(1) Access Control & § 164.312(d) Person/Entity Authentication",
                detail=(
                    f"Domain uses federated authentication ({entra.federation_brand_name or 'external IdP'}). "
                    "Domain detachment or tenant-to-tenant migration requires federation cutover planning "
                    "to prevent clinician SSO lockouts."
                ),
                remediation=(
                    "Inventory relying-party trusts, Imprivata/EHR SAML assertions, and Conditional Access "
                    "policies before converting federated domains to managed auth."
                ),
            )
        )
    elif entra.has_entra_tenant:
        findings.append(
            RiskFinding(
                code="ENTRA_MANAGED_TENANT",
                severity="INFO",
                title="Managed Microsoft Entra ID tenant detected",
                hipaa_reference="45 CFR § 164.312(a)(1) Access Control",
                detail=(
                    f"Active Entra tenant detected (tenant_id={entra.tenant_id or 'unresolved'}, "
                    f"namespace={entra.namespace_type}). Plan UPN collision checks and cross-tenant sync."
                ),
                remediation=(
                    "Audit ImmutableID, proxyAddresses, guest accounts, and MFA registration parity "
                    "prior to cross-tenant migration."
                ),
            )
        )

    # 2. Cross-platform mail heterogeneity
    if mail.email_platform == "Google Workspace" and entra.has_entra_tenant:
        score += 15
        findings.append(
            RiskFinding(
                code="SPLIT_IDENTITY_MAIL",
                severity="MEDIUM",
                title="Split identity and mail stack (Entra ID + Google Workspace)",
                hipaa_reference="45 CFR § 164.312(a)(1) Access Control & § 164.312(b) Audit Controls",
                detail=(
                    "Domain resolves an active Entra ID tenant while routing MX to Google Workspace. "
                    "Dual-identity sprawl complicates offboarding, MFA enforcement, and unified audit logging."
                ),
                remediation=(
                    "Map all shadow M365 licenses, SharePoint sites, and Google Workspace mail/drive workloads "
                    "into a single target directory architecture."
                ),
            )
        )
    elif mail.email_platform == "Other / Self-Hosted":
        score += 15
        findings.append(
            RiskFinding(
                code="SELF_HOSTED_OR_LEGACY_MX",
                severity="MEDIUM",
                title="Non-M365 / self-hosted mail routing detected",
                hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                detail=(
                    f"MX records ({', '.join(mail.mx_records[:3])}) do not match Microsoft 365 or Google Workspace. "
                    "Verify TLS enforcement, BAA coverage, and legacy mail server patch posture."
                ),
                remediation=(
                    "Audit mail relay dependencies (EHR notifications, e-fax, clinical scanners) before "
                    "routing cutover to Exchange Online."
                ),
            )
        )
    elif not mail.mx_records:
        score += 10
        findings.append(
            RiskFinding(
                code="NO_MX_RECORDS",
                severity="LOW",
                title="No MX records resolved for domain",
                hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                detail="Domain returned no MX records; confirm whether clinical mail uses an alternate domain.",
                remediation="Verify acquired entity's operational email domain(s) during Day-1 inventory.",
            )
        )

    # 3. External Secure Email Gateway (SEG)
    if mail.email_gateway != "None detected":
        findings.append(
            RiskFinding(
                code="EXTERNAL_SEG_PRESENT",
                severity="INFO",
                title=f"External Secure Email Gateway detected ({mail.email_gateway})",
                hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                detail=(
                    f"Inbound mail is fronted by {mail.email_gateway}. Cutovers require connector, "
                    "outbound smart-host, and encryption-rule realignment to avoid mail loops."
                ),
                remediation=(
                    "Export gateway allow/block lists, TLS partner policies, and HIPAA outbound DLP "
                    "encryption rules before modifying MX targets."
                ),
            )
        )

    # 4. SPF RFC 7208 budget & syntax risks
    if not spf.present:
        score += 15
        findings.append(
            RiskFinding(
                code="SPF_MISSING",
                severity="MEDIUM",
                title="No SPF record published",
                hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                detail="Without SPF, receiving mail servers cannot validate authorized senders for this clinic domain.",
                remediation="Inventory legitimate senders (M365, EHR, billing clearinghouse, marketing) and publish v=spf1.",
            )
        )
    else:
        if spf.multiple_spf_records:
            score += 20
            findings.append(
                RiskFinding(
                    code="SPF_MULTIPLE_RECORDS",
                    severity="HIGH",
                    title="Multiple v=spf1 TXT records cause RFC 7208 PermError",
                    hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                    detail="Publishing more than one SPF TXT record invalidates SPF evaluation across receivers.",
                    remediation="Consolidate all authorized sender mechanisms into a single v=spf1 TXT record.",
                )
            )
        if spf.exceeds_rfc7208_limit:
            score += 25
            findings.append(
                RiskFinding(
                    code="SPF_LOOKUP_OVERFLOW",
                    severity="HIGH",
                    title=f"SPF exceeds RFC 7208 10-DNS-lookup limit ({spf.dns_lookup_count} lookups)",
                    hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                    detail=(
                        f"Recursive SPF resolution requires {spf.dns_lookup_count} DNS lookups (limit is 10). "
                        "Adding a parent tenant include during M&A coexistence will trigger silent PermError "
                        "bounces on patient and payer emails."
                    ),
                    remediation=(
                        "Flatten or prune retired vendor includes before adding parent-tenant mail coexistence."
                    ),
                )
            )
        elif spf.near_limit:
            score += 10
            findings.append(
                RiskFinding(
                    code="SPF_NEAR_LIMIT",
                    severity="MEDIUM",
                    title=f"SPF near 10-DNS-lookup ceiling ({spf.dns_lookup_count}/10 lookups)",
                    hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                    detail=(
                        f"SPF already consumes {spf.dns_lookup_count} of 10 allowed DNS lookups, leaving "
                        "minimal headroom for dual-tenant M&A mail coexistence."
                    ),
                    remediation="Audit and remove stale SaaS/EHR includes prior to adding parent M365 includes.",
                )
            )
        if spf.all_qualifier == "+all":
            score += 25
            findings.append(
                RiskFinding(
                    code="SPF_PASS_ALL",
                    severity="HIGH",
                    title="SPF ends with +all (authorizes any internet host to spoof domain)",
                    hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                    detail="A +all mechanism nullifies SPF protection and elevates BEC/payer-diversion risk during M&A.",
                    remediation="Replace +all with ~all during validation and move to -all once senders are verified.",
                )
            )

    # 5. DMARC enforcement risks
    if not dmarc.present or dmarc.policy == "not published":
        score += 25
        findings.append(
            RiskFinding(
                code="DMARC_MISSING",
                severity="HIGH",
                title="No DMARC record published (_dmarc)",
                hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security & § 164.312(d) Authentication",
                detail=(
                    "No DMARC policy is published. Announced healthcare M&A transactions are prime targets "
                    "for vendor-payment redirection and clinician credential phishing."
                ),
                remediation=(
                    "Publish _dmarc with v=DMARC1; p=none; rua=... immediately, align DKIM across M365 "
                    "and clinical senders, then step up to p=quarantine and p=reject."
                ),
            )
        )
    elif dmarc.policy == "none":
        score += 15
        findings.append(
            RiskFinding(
                code="DMARC_UNENFORCED_NONE",
                severity="MEDIUM",
                title="DMARC set to p=none (monitoring only, unenforced)",
                hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                detail=(
                    "DMARC is published in monitor-only mode (p=none), permitting spoofed messages "
                    "to reach patients, payers, and acquired staff inboxes."
                ),
                remediation=(
                    "Verify DKIM selectors on Exchange Online and third-party RCM/EHR relays, then enforce "
                    "p=quarantine / p=reject."
                ),
            )
        )
    elif dmarc.policy in ("quarantine", "reject") and dmarc.pct < 100:
        score += 10
        findings.append(
            RiskFinding(
                code="DMARC_PARTIAL_PCT",
                severity="LOW",
                title=f"DMARC enforcement applied to only pct={dmarc.pct}% of traffic",
                hipaa_reference="45 CFR § 164.312(e)(1) Transmission Security",
                detail=f"Policy p={dmarc.policy} is configured with pct={dmarc.pct}, leaving partial spoofing exposure.",
                remediation="Review aggregate RUA reports and raise pct=100 once alignment passes.",
            )
        )

    score = min(100, score)
    if score >= 60:
        tier = "CRITICAL"
    elif score >= 35:
        tier = "ELEVATED"
    elif score >= 15:
        tier = "MODERATE"
    else:
        tier = "LOW"
    return score, tier, findings


def audit_domain(
    raw_domain: str,
    dns_resolver: Callable[[str, str, float], List[str]] = default_dns_resolver,
    http_get_json: Callable[[str, float], Tuple[int, Optional[dict]]] = default_http_get_json,
    timeout: float = 5.0,
) -> DomainAuditReport:
    domain = normalize_domain(raw_domain)
    entra = audit_entra_id(domain, http_get_json=http_get_json, timeout=timeout)
    spf = audit_spf(domain, dns_resolver=dns_resolver, timeout=timeout)
    dmarc = audit_dmarc(domain, dns_resolver=dns_resolver, timeout=timeout)

    mail = MailPosture()
    try:
        mail.mx_records = dns_resolver(domain, "MX", timeout)
    except Exception as exc:
        mail.errors.append(f"MX lookup error: {exc}")
    mail.email_platform, mail.email_gateway = classify_mx_records(mail.mx_records, spf.raw_record)

    score, tier, findings = evaluate_risks(entra, mail, spf, dmarc)
    return DomainAuditReport(
        domain=domain,
        audited_at_utc=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        entra=entra,
        mail=mail,
        spf=spf,
        dmarc=dmarc,
        risk_score=score,
        risk_tier=tier,
        findings=findings,
    )


def render_markdown(reports: Sequence[DomainAuditReport]) -> str:
    lines: List[str] = [
        "# Healthcare M&A M365 & Entra ID Pre-Close Readiness Report",
        "",
        f"Generated by **Mobtronic LLC** `m365-healthcare-ma-readiness` v{VERSION} (read-only external discovery).",
        "",
        f"> **Scope Notice:** {COMPLIANCE_DISCLAIMER}",
        "",
        "## Executive Summary",
        "",
        "| Domain | Entra Tenant | Namespace | Email Platform | External Gateway | SPF Lookups | DMARC Policy | Risk Score | Tier |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in reports:
        entra_cell = (r.entra.tenant_id[:8] + "...") if r.entra.tenant_id else ("Yes" if r.entra.has_entra_tenant else "None")
        spf_cell = f"{r.spf.dns_lookup_count}/10" + (" (OVER)" if r.spf.exceeds_rfc7208_limit else "") if r.spf.present else "Missing"
        dmarc_cell = f"`p={r.dmarc.policy}`" if r.dmarc.present else "Not published"
        lines.append(
            f"| `{r.domain}` | `{entra_cell}` | {r.entra.namespace_type} | {r.mail.email_platform} "
            f"| {r.mail.email_gateway} | {spf_cell} | {dmarc_cell} | {r.risk_score}/100 | **{r.risk_tier}** |"
        )

    for r in reports:
        lines.extend([
            "",
            f"## Domain Detail: `{r.domain}`",
            "",
            f"- **Audited (UTC):** `{r.audited_at_utc}`",
            f"- **Entra Tenant ID:** `{r.entra.tenant_id or 'None detected'}` (`{r.entra.namespace_type}`)",
            f"- **Email Platform:** {r.mail.email_platform} | **External Gateway:** {r.mail.email_gateway}",
            f"- **MX Records:** {', '.join(f'`{m}`' for m in r.mail.mx_records) or 'None resolved'}",
            f"- **SPF (`{r.spf.dns_lookup_count}` lookups):** `{r.spf.raw_record or 'Not published'}`",
            f"- **DMARC:** `{r.dmarc.raw_record or 'Not published'}`",
            "",
            "### Findings Mapped to HIPAA 45 CFR § 164.312 Technical Safeguard Areas",
            "",
        ])
        if not r.findings:
            lines.append("- No observable external DNS or federation blockers detected.")
        else:
            for f in r.findings:
                lines.append(f"- **[{f.severity}] {f.title}** (`{f.code}`)")
                lines.append(f"  - *HIPAA Safeguard Reference:* {f.hipaa_reference}")
                lines.append(f"  - *Observation:* {f.detail}")
                lines.append(f"  - *Recommended Action:* {f.remediation}")

    lines.extend([
        "",
        "## Next Steps & Reference Architecture",
        "",
        f"- **Fixed-Scope M365 & AD Consolidation Readiness ($5,500):** {CANONICAL_LINKS['readiness_package']}",
        f"- **47-Point Post-Acquisition Healthcare IT Checklist:** {CANONICAL_LINKS['ma_checklist']}",
        f"- **Public Healthcare M&A DNS & DMARC Benchmarks:** {CANONICAL_LINKS['dns_benchmarks']}",
        "",
    ])
    return "\n".join(lines)


def render_json(reports: Sequence[DomainAuditReport]) -> str:
    payload = {
        "tool": "mobtronic-m365-healthcare-ma-readiness",
        "version": VERSION,
        "publisher": "Mobtronic LLC",
        "publisher_url": CANONICAL_LINKS["organization"],
        "references": CANONICAL_LINKS,
        "disclaimer": COMPLIANCE_DISCLAIMER,
        "domains_audited": len(reports),
        "reports": [asdict(r) for r in reports],
    }
    return json.dumps(payload, indent=2)


def _load_domains(args: argparse.Namespace) -> List[str]:
    raw: List[str] = []
    if args.domains:
        raw.extend(args.domains)
    if args.domains_file:
        with open(args.domains_file, "r", encoding="utf-8") as fh:
            for line in fh:
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#"):
                    raw.append(cleaned)
    return raw


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="m365_ma_audit.py",
        description=(
            "Mobtronic LLC read-only pre-close Microsoft 365, Entra ID, SPF 10-lookup, "
            "and DMARC readiness diagnostic for healthcare M&A."
        ),
    )
    p.add_argument("domains", nargs="*", help="One or more clinic domains to audit (e.g. clinic.org)")
    p.add_argument("--domains-file", help="Path to newline-delimited list of domains")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    p.add_argument("--output", help="Optional output file path (defaults to stdout)")
    p.add_argument("--timeout", type=float, default=5.0, help="Per-query network timeout in seconds")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    domains = _load_domains(args)
    if not domains:
        parser.print_help(sys.stderr)
        return 2

    reports: List[DomainAuditReport] = []
    for d in domains:
        try:
            reports.append(audit_domain(d, timeout=args.timeout))
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    rendered = render_json(reports) if args.format == "json" else render_markdown(reports)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
