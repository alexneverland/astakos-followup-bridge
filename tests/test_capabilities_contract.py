"""Contract and parity tests for astakos_capabilities.json."""

import copy
import importlib
import os
from pathlib import Path
import unittest

from astakos_followup_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    BRIDGE_CAPABILITIES,
    CAPABILITY_CONTRACT_VERSION,
    SCHEMA_VERSION,
    build_bridge_capabilities,
    validate_bridge_capabilities,
)
from astakos_followup_bridge.capabilities import (
    CAPABILITIES_FILENAME,
    canonical_capabilities_json,
    parse_json_no_duplicates,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = REPO_ROOT / "integration" / "hermes" / "astakos-followup-bridge"


class BridgeCapabilitiesContractTests(unittest.TestCase):
    def test_root_and_integration_manifests_match_runtime_contract(self):
        root_bytes = (REPO_ROOT / CAPABILITIES_FILENAME).read_bytes().replace(b"\r\n", b"\n")
        integ_bytes = (INTEGRATION_DIR / CAPABILITIES_FILENAME).read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(root_bytes, integ_bytes)
        self.assertEqual(root_bytes.decode("utf-8"), canonical_capabilities_json())

        parsed = parse_json_no_duplicates(root_bytes.decode("utf-8"))
        self.assertEqual(parsed, build_bridge_capabilities())
        self.assertEqual(parsed, BRIDGE_CAPABILITIES)
        ok, reason = validate_bridge_capabilities(parsed)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "ok")
        self.assertEqual(CAPABILITY_CONTRACT_VERSION, 1)

    def test_advertised_capabilities_match_actual_bridge_runtime_symbols(self):
        caps = build_bridge_capabilities()
        self.assertEqual(caps["schema"]["bridge_db"], SCHEMA_VERSION)
        self.assertEqual(caps["schema"]["memory_db"], ASTAKOS_SUPPORTED_SCHEMA_VERSION)

        ap = caps["capabilities"]["authoritative_policy_status"]
        comp_mod_name, comp_attr = ap["companion_entry"].split(":", 1)
        sig_mod_name, sig_attr = ap["auto_signature_entry"].split(":", 1)
        comp_cls = getattr(importlib.import_module(comp_mod_name), comp_attr)
        sig_fn = getattr(importlib.import_module(sig_mod_name), sig_attr)
        self.assertTrue(callable(getattr(comp_cls, "load", None)))
        self.assertTrue(callable(getattr(comp_cls, "_live_key", None)))
        self.assertTrue(callable(getattr(comp_cls, ap["live_status_method"], None)))
        self.assertTrue(callable(sig_fn))

        from astakos_followup_bridge.delivery import PreSendVerifier

        self.assertTrue(PreSendVerifier is not None)

    def test_validator_rejects_malformed_incompatible_and_incomplete_contracts(self):
        valid = build_bridge_capabilities()

        with self.assertRaises(ValueError):
            parse_json_no_duplicates('{"contract_version": 1, "contract_version": 1}')
        with self.assertRaises(ValueError):
            parse_json_no_duplicates('{"contract_version": NaN}')

        bad_cases = [
            ("non_mapping", []),
            ("wrong_contract_version", {**copy.deepcopy(valid), "contract_version": 2}),
            ("bool_contract_version", {**copy.deepcopy(valid), "contract_version": True}),
            ("wrong_plugin", {**copy.deepcopy(valid), "plugin": "other-plugin"}),
            ("missing_schema", {k: v for k, v in copy.deepcopy(valid).items() if k != "schema"}),
            ("bad_bridge_schema", {**copy.deepcopy(valid), "schema": {"bridge_db": 7, "memory_db": 3}}),
            ("bool_bridge_schema", {**copy.deepcopy(valid), "schema": {"bridge_db": True, "memory_db": 3}}),
            ("bad_memory_schema", {**copy.deepcopy(valid), "schema": {"bridge_db": 6, "memory_db": 4}}),
            ("missing_capabilities", {k: v for k, v in copy.deepcopy(valid).items() if k != "capabilities"}),
        ]
        for label, payload in bad_cases:
            with self.subTest(case=label):
                ok, reason = validate_bridge_capabilities(payload)
                self.assertFalse(ok, f"{label} unexpectedly passed")
                self.assertNotEqual(reason, "ok")

        mutations = [
            ("missing_vd", lambda c: c["capabilities"].pop("verified_dedup_safety")),
            ("vd_version_2", lambda c: c["capabilities"]["verified_dedup_safety"].__setitem__("version", 2)),
            ("vd_bool_version", lambda c: c["capabilities"]["verified_dedup_safety"].__setitem__("version", True)),
            ("suppression_false", lambda c: c["capabilities"]["verified_dedup_safety"].__setitem__("suppression_enforcement", False)),
            ("fencing_false", lambda c: c["capabilities"]["verified_dedup_safety"].__setitem__("final_send_fencing", False)),
            ("lineage_false", lambda c: c["capabilities"]["verified_dedup_safety"].__setitem__("lineage_budget_preservation", False)),
            ("missing_ap", lambda c: c["capabilities"].pop("authoritative_policy_status")),
            ("ap_version_2", lambda c: c["capabilities"]["authoritative_policy_status"].__setitem__("version", 2)),
            ("bad_companion_entry", lambda c: c["capabilities"]["authoritative_policy_status"].__setitem__("companion_entry", "evil:Obj")),
            ("bad_live_method", lambda c: c["capabilities"]["authoritative_policy_status"].__setitem__("live_status_method", "mutate")),
            ("bad_sig_entry", lambda c: c["capabilities"]["authoritative_policy_status"].__setitem__("auto_signature_entry", "evil:sig")),
            ("readonly_false", lambda c: c["capabilities"]["authoritative_policy_status"].__setitem__("readonly_safe", False)),
        ]
        for label, mutate in mutations:
            with self.subTest(case=label):
                payload = copy.deepcopy(valid)
                mutate(payload)
                ok, reason = validate_bridge_capabilities(payload)
                self.assertFalse(ok, f"{label} unexpectedly passed")
                self.assertNotEqual(reason, "ok")

    @unittest.skipUnless(os.environ.get("BRIDGE_TEST_HERMES") == "1", "requires Hermes runtime")
    def test_hermes_manifest_parser_accepts_sibling_capabilities_file(self):
        from hermes_cli.plugins_manifest import parse_manifest_file

        manifest = parse_manifest_file(REPO_ROOT / "plugin.yaml", REPO_ROOT, "user", "")
        self.assertEqual(manifest.name, "astakos-followup-bridge")
        self.assertTrue((REPO_ROOT / CAPABILITIES_FILENAME).is_file())


if __name__ == "__main__":
    unittest.main()
