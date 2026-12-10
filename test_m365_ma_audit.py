#!/usr/bin/env python3
"""Unit tests for m365_ma_audit.py (100% offline/deterministic)."""

from __future__ import annotations

import json
import unittest
from typing import Dict, List, Optional, Tuple

import m365_ma_audit as mod


class TestM365MaAudit(unittest.TestCase):
    def _make_stub_resolvers(
        self,
        dns_map: Dict[Tuple[str, str], List[str]],
        http_map: Dict[str, Tuple[int, Optional[dict]]],
    ):
        def resolver(qname: str, rtype: str, timeout: float = 4.0) -> List[str]:
            return list(dns_map.get((qname.lower(), rtype.upper()), []))

        def http_get(url: str, timeout: float = 6.0) -> Tuple[int, Optional[dict]]:
            for key, val in http_map.items():
                if key in url:
                    return val
            return 404, None

        return resolver, http_get

    def test_normalize_domain_variants(self):
        self.assertEqual(mod.normalize_domain("https://www.ClinicOne.org/contact"), "clinicone.org")
        self.assertEqual(mod.normalize_domain("  clinic-two.health. "), "clinic-two.health")
        with self.assertRaises(ValueError):
            mod.normalize_domain("not a domain")

    def test_entra_federated_and_spf_overflow_high_risk(self):
        # 12 nested DNS lookups to trigger RFC 7208 PermError (>10)
        dns_map = {
            ("acqclinic.org", "MX"): ["mxa-001234.gslb.pphosted.com"],
            ("acqclinic.org", "TXT"): [
                "v=spf1 include:spf.protection.outlook.com include:vendor1.example "
                "include:vendor2.example include:vendor3.example a mx exists:check.acqclinic.org ~all"
            ],
            ("spf.protection.outlook.com", "TXT"): ["v=spf1 include:spfa.protection.outlook.com -all"],
            ("spfa.protection.outlook.com", "TXT"): ["v=spf1 ip4:40.92.0.0/15 -all"],
            ("vendor1.example", "TXT"): ["v=spf1 include:sub1.example include:sub2.example ~all"],
            ("vendor2.example", "TXT"): ["v=spf1 include:sub3.example a ~all"],
            ("vendor3.example", "TXT"): ["v=spf1 mx -all"],
            ("_dmarc.acqclinic.org", "TXT"): [],
        }
        http_map = {
            "openid-configuration": (
                200,
                {
                    "issuer": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0",
                    "token_endpoint": "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token",
                },
            ),
            "getuserrealm.srf": (
                200,
                {
                    "NameSpaceType": "Federated",
                    "FederationBrandName": "AcqClinic ADFS",
                    "CloudInstanceName": "microsoftonline.com",
                    "AuthURL": "https://adfs.acqclinic.org/adfs/ls/",
                    "FederationProtocol": "WSTrust",
                },
            ),
        }
        res, http = self._make_stub_resolvers(dns_map, http_map)
        rep = mod.audit_domain("acqclinic.org", dns_resolver=res, http_get_json=http)

        self.assertTrue(rep.entra.has_entra_tenant)
        self.assertEqual(rep.entra.tenant_id, "11111111-2222-3333-4444-555555555555")
        self.assertEqual(rep.entra.namespace_type, "Federated")
        self.assertEqual(rep.mail.email_platform, "Microsoft 365")
        self.assertEqual(rep.mail.email_gateway, "Proofpoint")
        self.assertTrue(rep.spf.exceeds_rfc7208_limit)
        self.assertGreater(rep.spf.dns_lookup_count, 10)
        self.assertEqual(rep.dmarc.policy, "not published")
        self.assertEqual(rep.risk_tier, "CRITICAL")
        codes = {f.code for f in rep.findings}
        self.assertIn("ENTRA_FEDERATED_IDP", codes)
        self.assertIn("SPF_LOOKUP_OVERFLOW", codes)
        self.assertIn("DMARC_MISSING", codes)

    def test_healthy_m365_managed_domain_low_risk(self):
        dns_map = {
            ("cleanclinic.org", "MX"): ["cleanclinic-org.mail.protection.outlook.com"],
            ("cleanclinic.org", "TXT"): ["v=spf1 include:spf.protection.outlook.com -all"],
            ("spf.protection.outlook.com", "TXT"): ["v=spf1 ip4:40.92.0.0/15 -all"],
            ("_dmarc.cleanclinic.org", "TXT"): ["v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@cleanclinic.org"],
        }
        http_map = {
            "openid-configuration": (
                200,
                {"issuer": "https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/v2.0"},
            ),
            "getuserrealm.srf": (200, {"NameSpaceType": "Managed", "CloudInstanceName": "microsoftonline.com"}),
        }
        res, http = self._make_stub_resolvers(dns_map, http_map)
        rep = mod.audit_domain("cleanclinic.org", dns_resolver=res, http_get_json=http)

        self.assertEqual(rep.mail.email_platform, "Microsoft 365")
        self.assertEqual(rep.mail.email_gateway, "None detected")
        self.assertEqual(rep.spf.dns_lookup_count, 1)
        self.assertFalse(rep.spf.exceeds_rfc7208_limit)
        self.assertTrue(rep.dmarc.enforced)
        self.assertEqual(rep.risk_score, 0)
        self.assertEqual(rep.risk_tier, "LOW")

    def test_split_entra_plus_google_workspace_and_dmarc_none(self):
        dns_map = {
            ("hybridgroup.com", "MX"): ["aspmx.l.google.com", "alt1.aspmx.l.google.com"],
            ("hybridgroup.com", "TXT"): ["v=spf1 include:_spf.google.com ~all"],
            ("_spf.google.com", "TXT"): ["v=spf1 ip4:35.190.247.0/24 ~all"],
            ("_dmarc.hybridgroup.com", "TXT"): ["v=DMARC1; p=none; rua=mailto:sec@hybridgroup.com"],
        }
        http_map = {
            "openid-configuration": (
                200,
                {"issuer": "https://login.microsoftonline.com/99999999-8888-7777-6666-555555555555/v2.0"},
            ),
            "getuserrealm.srf": (200, {"NameSpaceType": "Managed"}),
        }
        res, http = self._make_stub_resolvers(dns_map, http_map)
        rep = mod.audit_domain("hybridgroup.com", dns_resolver=res, http_get_json=http)
        self.assertEqual(rep.mail.email_platform, "Google Workspace")
        codes = {f.code for f in rep.findings}
        self.assertIn("SPLIT_IDENTITY_MAIL", codes)
        self.assertIn("DMARC_UNENFORCED_NONE", codes)

    def test_gateway_fronted_without_clear_spf_is_unclassified(self):
        platform, gw = mod.classify_mx_records(["us-smtp-inbound-1.mimecast.com"], "v=spf1 include:us._netblocks.mimecast.com -all")
        self.assertEqual(gw, "Mimecast")
        self.assertEqual(platform, "Unclassified")

    def test_spf_loop_protection_and_multiple_records(self):
        dns_map = {
            ("loop.org", "MX"): ["mail.loop.org"],
            ("loop.org", "TXT"): [
                "v=spf1 include:b.loop.org +all",
                "v=spf1 include:other.loop.org -all",
            ],
            ("b.loop.org", "TXT"): ["v=spf1 include:loop.org ~all"],
            ("_dmarc.loop.org", "TXT"): ["v=DMARC1; p=quarantine; pct=50"],
        }
        res, http = self._make_stub_resolvers(dns_map, {})
        rep = mod.audit_domain("loop.org", dns_resolver=res, http_get_json=http)
        self.assertTrue(rep.spf.multiple_spf_records)
        self.assertEqual(rep.spf.all_qualifier, "+all")
        codes = {f.code for f in rep.findings}
        self.assertIn("SPF_MULTIPLE_RECORDS", codes)
        self.assertIn("SPF_PASS_ALL", codes)
        self.assertIn("DMARC_PARTIAL_PCT", codes)

    def test_markdown_and_json_render_canonical_links_and_disclaimer(self):
        dns_map = {
            ("sample.org", "MX"): ["sample-org.mail.protection.outlook.com"],
            ("sample.org", "TXT"): ["v=spf1 include:spf.protection.outlook.com -all"],
            ("_dmarc.sample.org", "TXT"): ["v=DMARC1; p=reject"],
        }
        res, http = self._make_stub_resolvers(dns_map, {})
        rep = mod.audit_domain("sample.org", dns_resolver=res, http_get_json=http)

        md = mod.render_markdown([rep])
        self.assertIn("https://mobtronic.org/packages/m365-ad-consolidation-readiness", md)
        self.assertIn("https://mobtronic.org/checklist", md)
        self.assertIn("https://mobtronic.org/benchmarks", md)
        self.assertIn("does not certify, ensure, or guarantee", md)
        self.assertNotIn("BAA-free", md)

        raw_json = mod.render_json([rep])
        parsed = json.loads(raw_json)
        self.assertEqual(parsed["publisher"], "Mobtronic LLC")
        self.assertEqual(parsed["domains_audited"], 1)
        self.assertEqual(parsed["reports"][0]["domain"], "sample.org")


if __name__ == "__main__":
    unittest.main()
