from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from idmap.adapters import AdapterPolicy  # noqa: E402
from idmap.located_json import LocatedParseError, parse_located  # noqa: E402
from idmap.pipeline import load_runtime, process_claim, run_batch  # noqa: E402
from idmap.references import MappingDecision  # noqa: E402
from idmap.schema import FieldDecision, RecordVerdict, Reason  # noqa: E402
from idmap.security import sign_endorsement  # noqa: E402
from tools.crosscheck import exhaustive_crosscheck  # noqa: E402

REFERENCE_DIR = ROOT / "reference"


def make_envelope(provider: str, payload: dict, *, record_id: str = "R1",
                  field_paths: list[str] | None = None,
                  issuer_id: str | None = None, aud: str = "target-identity-gateway",
                  tamper_mac: bool = False, scopes: dict[str, str] | None = None) -> str:
    refs, trust_store = load_runtime(REFERENCE_DIR)
    issuer_id = issuer_id or f"iss-{provider}-1"
    trust = trust_store[issuer_id]
    if field_paths is None:
        field_paths = sorted(_all_payload_pointers(payload))
    scope_name = (scopes or {}).get("default", "scope-0")
    mac = sign_endorsement(trust=trust, iss=issuer_id, aud=aud, provider=provider,
                           record_id=record_id, scope=scope_name,
                           field_paths=field_paths, payload=payload)
    if tamper_mac:
        mac = "f" * len(mac)
    envelope = {
        "iss": issuer_id, "aud": aud, "provider": provider,
        "record_id": record_id, "payload": payload,
        "endorsements": [{"scope": scope_name, "field_paths": field_paths, "mac": mac}],
    }
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))


def _all_payload_pointers(payload: dict, prefix: str = "") -> list[str]:
    paths: list[str] = []
    for key, value in payload.items():
        pointer = f"{prefix}/{key}"
        paths.append(pointer)
        if isinstance(value, dict):
            paths.extend(_all_payload_pointers(value, pointer))
    return paths


class LocatedJsonTests(unittest.TestCase):
    def test_locations_and_pointer_nested(self):
        node = parse_located('{"a": {"b": [1, 2]}}')
        leaf = node.lookup("/a/b/1")
        self.assertEqual(leaf.value, 2)
        self.assertEqual(leaf.pointer, "/a/b/1")
        self.assertGreaterEqual(leaf.location.line, 1)

    def test_duplicate_keys_kept_and_flagged(self):
        node = parse_located('{"x": 1, "x": 1}')
        self.assertEqual(len(node.duplicates), 1)
        self.assertFalse(node.duplicates[0].conflict)
        self.assertEqual(len(node.entries), 2)  # 两次出现都保留

        conflict = parse_located('{"x": 1, "x": "1"}')
        self.assertTrue(conflict.duplicates[0].conflict)  # 同名不同类型

    def test_malformed_reports_position(self):
        with self.assertRaises(LocatedParseError) as ctx:
            parse_located('{"a": 1, "b": }')
        self.assertIsNotNone(ctx.exception.location)


class AlphaAdapterTests(unittest.TestCase):
    def setUp(self):
        self.refs, self.trust = load_runtime(REFERENCE_DIR)

    def test_accepted_and_provenance(self):
        payload = {"subject_id": "u1", "display_name": "n", "email": "e@x",
                   "department": "d", "entitlements": ["vpn"],
                   "manager": {"id": "m1"}, "roles": ["viewer", "editor"]}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 1, self.refs, self.trust)
        self.assertEqual(record.verdict, RecordVerdict.ACCEPTED)
        self.assertEqual(record.normalized["roles"], ["viewer", "editor"])
        self.assertTrue(all("source_pointer" in p for p in record.provenance))

    def test_empty_list_is_accepted_empty_not_missing(self):
        payload = {"subject_id": "u2", "roles": []}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 2, self.refs, self.trust)
        self.assertIn("roles", record.accepted_empty)
        self.assertEqual(record.fields["roles"]["decision"],
                         FieldDecision.ACCEPTED_EMPTY.value)
        self.assertEqual(record.security_unknown, [])

    def test_empty_marker_is_rejected(self):
        payload = {"subject_id": "u3", "email": "-", "roles": ["viewer"]}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 3, self.refs, self.trust)
        self.assertEqual(record.fields["email"]["reason"], Reason.EMPTY_MARKER.value)
        self.assertEqual(record.verdict, RecordVerdict.PARTIALLY_ACCEPTED)

    def test_forbidden_legacy_admin_cannot_escalate(self):
        payload = {"subject_id": "u4", "roles": ["legacy_admin"]}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 4, self.refs, self.trust)
        self.assertNotIn("roles", record.normalized)
        self.assertEqual(record.fields["roles"]["decision"],
                         FieldDecision.REJECTED.value)
        rejected = record.fields["roles"]["rejected_elements"][0]
        self.assertEqual(rejected["reason"], Reason.FORBIDDEN_MAPPING.value)

    def test_missing_token_rejected(self):
        payload = {"subject_id": "u5", "roles": ["guest"]}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 5, self.refs, self.trust)
        self.assertEqual(record.fields["roles"]["rejected_elements"][0]["reason"],
                         Reason.NOT_IN_ENUM.value)

    def test_duplicate_conflict_rejects_field(self):
        payload = {"subject_id": "u6", "department": "engineering",
                   "roles": ["viewer"]}
        raw = make_envelope("alpha", payload)
        # 冲突值在前、原值在最后一次出现：MAC 仍有效，冲突由解析器捕获
        raw = raw.replace('"department":"engineering"',
                          '"department":"sales","department":"engineering"', 1)
        record = process_claim(raw, 6, self.refs, self.trust)
        self.assertEqual(record.fields["department"]["reason"],
                         Reason.DUPLICATE_CONFLICT.value)
        self.assertTrue(record.duplicate_conflicts)

    def test_duplicate_same_value_is_recorded_but_accepted(self):
        payload = {"subject_id": "u6b", "department": "engineering",
                   "roles": ["viewer"]}
        raw = make_envelope("alpha", payload)
        raw = raw.replace('"department":"engineering"',
                          '"department":"engineering","department":"engineering"', 1)
        record = process_claim(raw, 6, self.refs, self.trust)
        self.assertEqual(record.fields["department"]["decision"],
                         FieldDecision.ACCEPTED.value)
        self.assertEqual(record.duplicate_conflicts, [])
        self.assertEqual(len(record.duplicate_same_value), 1)
        self.assertEqual(record.duplicate_same_value[0]["key"], "department")
        self.assertIn("duplicate_same", " ".join(record.reasons))

    def test_type_mismatch_same_name_different_type(self):
        payload = {"subject_id": "u7", "roles": {"role": "viewer"}}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 7, self.refs, self.trust)
        self.assertEqual(record.fields["roles"]["reason"], Reason.TYPE_MISMATCH.value)

    def test_null_scalar_and_null_roles_are_empty_markers(self):
        payload = {"subject_id": "u8", "department": None, "roles": None}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 8, self.refs, self.trust)
        self.assertEqual(record.fields["department"]["reason"], Reason.EMPTY_MARKER.value)
        self.assertEqual(record.fields["roles"]["reason"], Reason.EMPTY_MARKER.value)

    def test_fully_rejected_role_field_has_concrete_reason(self):
        payload = {"subject_id": "u9", "roles": ["guest"]}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 9, self.refs, self.trust)
        self.assertEqual(record.fields["roles"]["reason"], Reason.NOT_IN_ENUM.value)
        self.assertNotIn("roles:none", record.reasons)


class BetaAdapterTests(unittest.TestCase):
    def setUp(self):
        self.refs, self.trust = load_runtime(REFERENCE_DIR)

    def test_nested_cross_version_mapping(self):
        payload = {"identity": {"id": "b1", "name": "bn",
                                "contact": {"email": "b@x"}, "department": "fin"},
                   "access": {"entitlements": ["dash"], "roles": ["view", "ops"]}}
        raw = make_envelope("beta", payload)
        record = process_claim(raw, 1, self.refs, self.trust)
        self.assertEqual(record.verdict, RecordVerdict.ACCEPTED)
        self.assertEqual(record.normalized["roles"], ["viewer", "operator"])
        # 嵌套位置可回溯：信封绝对指针 + payload 相对指针同时保留
        pointer = next(p for p in record.provenance if p["target_field"] == "email")
        self.assertEqual(pointer["source_pointer"], "/payload/identity/contact/email")
        self.assertEqual(pointer["payload_pointer"], "/identity/contact/email")

    def test_beta_legacy_owner_forbidden(self):
        payload = {"identity": {"id": "b2"},
                   "access": {"roles": ["legacy_owner"]}}
        raw = make_envelope("beta", payload)
        record = process_claim(raw, 2, self.refs, self.trust)
        self.assertEqual(record.fields["roles"]["rejected_elements"][0]["reason"],
                         Reason.FORBIDDEN_MAPPING.value)

    def test_cross_context_shard_blocked(self):
        payload = {"identity": {"id": "b3"},
                   "access": {"roles": ["view"],
                              "role_shards": [{"scope": "scope-9", "values": ["ops"]}]}}
        raw = make_envelope("beta", payload,
                            field_paths=["/identity/id", "/access/roles",
                                         "/access/role_shards"])
        record = process_claim(raw, 3, self.refs, self.trust)
        reasons = [e["reason"] for e in
                   record.fields["roles"]["rejected_elements"]]
        self.assertIn(Reason.CROSS_CONTEXT.value, reasons)

    def test_same_scope_shards_combined(self):
        payload = {"identity": {"id": "b4"},
                   "access": {"roles": ["view"],
                              "role_shards": [{"scope": "scope-0",
                                               "values": ["ops", "audit"]}]}}
        raw = make_envelope("beta", payload,
                            field_paths=["/identity/id", "/access/roles",
                                         "/access/role_shards"])
        record = process_claim(raw, 4, self.refs, self.trust)
        self.assertEqual(set(record.normalized["roles"]),
                         {"viewer", "operator", "auditor"})


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.refs, self.trust = load_runtime(REFERENCE_DIR)

    def test_bad_mac_is_security_unknown(self):
        payload = {"subject_id": "s1", "roles": ["viewer"]}
        raw = make_envelope("alpha", payload, tamper_mac=True)
        record = process_claim(raw, 1, self.refs, self.trust)
        self.assertTrue(record.security_unknown)
        self.assertEqual(record.verdict, RecordVerdict.REJECTED)
        self.assertEqual(record.security["reason"], "bad_mac")

    def test_unknown_issuer(self):
        payload = {"subject_id": "s2", "roles": ["viewer"]}
        raw = make_envelope("alpha", payload, issuer_id="iss-rogue-1")
        record = process_claim(raw, 2, self.refs, self.trust)
        self.assertEqual(record.security["reason"], "unknown_issuer")
        self.assertEqual(record.normalized, {})

    def test_audience_mismatch(self):
        payload = {"subject_id": "s3", "roles": ["viewer"]}
        raw = make_envelope("alpha", payload, aud="wrong")
        record = process_claim(raw, 3, self.refs, self.trust)
        self.assertEqual(record.security["reason"], "audience_mismatch")

    def test_malformed_envelope_terminal_reject(self):
        result = run_batch(['{"iss": "iss-alpha-1", "payload": '],
                           self.refs, self.trust)
        self.assertEqual(result.verdict_counts[RecordVerdict.REJECTED.value], 1)
        self.assertIsNotNone(result.first_malformed)
        self.assertIsNotNone(result.first_malformed["location"])
        self.assertIn("offset", result.first_malformed["location"])
        record = result.records[0]
        self.assertEqual(record.security["parse_location"],
                         result.first_malformed["location"])


class CrosscheckTests(unittest.TestCase):
    def setUp(self):
        self.refs, self.trust = load_runtime(REFERENCE_DIR)

    def test_strict_policy_zero_admin_escalation(self):
        result = exhaustive_crosscheck(self.refs)
        self.assertTrue(result["strict_policy_safe"])
        self.assertEqual(result["strict_admin_escalations"], [])
        # 朴素口径必须能产出旧来源 -> admin 的反例，证明检查有效
        self.assertTrue(result["naive_policy_demonstrates_escalation"])
        tokens = {(c["provider"], c["source_token"])
                  for c in result["naive_admin_counterexamples"]}
        self.assertIn(("alpha", "legacy_admin"), tokens)
        self.assertIn(("beta", "legacy_owner"), tokens)

    def test_naive_policy_actual_escalation_blocked_in_pipeline_strict(self):
        # 同一 token 在严格管道下不会变成 admin
        payload = {"subject_id": "x1", "roles": ["legacy_admin"]}
        raw = make_envelope("alpha", payload)
        record = process_claim(raw, 1, self.refs, self.trust)
        self.assertNotIn("admin", record.normalized.get("roles", []))


class SingleMappingExperimentTests(unittest.TestCase):
    def setUp(self):
        self.refs, self.trust = load_runtime(REFERENCE_DIR)

    def test_replace_single_mapping_is_isolated(self):
        r1 = self.refs.replace_mapping("alpha", "viewer",
                                       MappingDecision.FORBIDDEN, None)
        # 钉版不变
        self.assertEqual(self.refs.resolve("alpha", "viewer").decision,
                         MappingDecision.DIRECT)
        self.assertEqual(r1.resolve("alpha", "viewer").decision,
                         MappingDecision.FORBIDDEN)
        # 其它 provider / token 不受影响
        self.assertEqual(r1.resolve("beta", "view").target_role, "viewer")

    def test_replay_determinism_on_small_batch(self):
        payloads = [
            {"subject_id": f"u{i}", "roles": ["viewer", "legacy_admin", "guest"]}
            for i in range(20)
        ]
        raws = [make_envelope("alpha", p, record_id=f"R{i}")
                for i, p in enumerate(payloads)]
        first = run_batch(raws, self.refs, self.trust)
        refs2, trust2 = load_runtime(REFERENCE_DIR)
        second = run_batch(raws, refs2, trust2)
        self.assertEqual(
            [r.to_dict() for r in first.records],
            [r.to_dict() for r in second.records],
        )
        # legacy_admin / guest 都产生解释，但都被拒绝
        self.assertGreater(first.mapping_use[("alpha", "legacy_admin")], 0)
        self.assertEqual(first.mapping_accept[("alpha", "legacy_admin")], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
