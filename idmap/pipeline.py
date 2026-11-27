"""归一化管道：信封验真 -> 重复键检查 -> 适配器 -> 记录级裁决 -> 审计记录。

审计输出刻意把三种状态分列：
* accepted_empty  —— 合法空集合（显式空列表且在签注范围内）；
* security_unknown —— 安全校验未知（未知发行方/受众不符/坏 MAC/缺签注）；
* rejected        —— 有确定证据的拒绝（类型、枚举、禁止映射、重复冲突等）。
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .adapters import AdapterPolicy, FieldOutcome, build_adapter
from .located_json import LocatedParseError
from .references import ReferenceStore, load_reference_store, load_trust_store
from .schema import FieldDecision, RecordVerdict, Reason
from .security import SecurityVerdict, verify_envelope


@dataclass
class AuditRecord:
    ordinal: int
    record_id: str
    provider: str
    verdict: RecordVerdict
    normalized: dict
    fields: dict[str, dict]
    accepted_empty: list[str]
    security_unknown: list[str]
    rejected_fields: list[str]
    reasons: list[str]
    duplicate_conflicts: list[dict]
    duplicate_same_value: list[dict]
    security: dict
    provenance: list[dict]

    def to_dict(self) -> dict:
        return {
            "ordinal": self.ordinal,
            "record_id": self.record_id,
            "provider": self.provider,
            "verdict": self.verdict.value,
            "normalized": self.normalized,
            "fields": self.fields,
            "accepted_empty": self.accepted_empty,
            "security_unknown": self.security_unknown,
            "rejected_fields": self.rejected_fields,
            "reasons": self.reasons,
            "duplicate_conflicts": self.duplicate_conflicts,
            "duplicate_same_value": self.duplicate_same_value,
            "security": self.security,
            "provenance": self.provenance,
        }


@dataclass
class BatchResult:
    records: list[AuditRecord]
    verdict_counts: Counter
    reason_counts: Counter
    provider_counts: dict[str, Counter]
    # (provider, source_token) -> 被解释（尝试映射）次数
    mapping_use: Counter
    # (provider, source_token) -> 接受次数 / 拒绝次数
    mapping_accept: Counter
    mapping_reject: Counter
    first_malformed: dict | None

    def digest_payload(self) -> dict:
        """供整体复验哈希使用的稳定结构（不含内存指针）。"""
        return {
            "records": [r.to_dict() for r in self.records],
            "verdict_counts": dict(self.verdict_counts),
            "reason_counts": dict(self.reason_counts),
            "mapping_use": {f"{p}|{t}": n for (p, t), n in sorted(self.mapping_use.items())},
        }


def _field_view(outcome: FieldOutcome) -> dict:
    view = {
        "decision": outcome.decision.value,
        "reason": outcome.reason.value,
        "source_pointer": outcome.source_pointer,
        "source_location": outcome.source_location,
        "accepted_value": outcome.accepted_value,
        "notes": outcome.notes,
    }
    if outcome.rejected_elements:
        view["rejected_elements"] = [
            {
                "value": e.value,
                "reason": e.reason.value,
                "detail": e.detail,
                "source_pointer": e.source_pointer,
                "source_location": e.source_location,
                "mapping_token": e.mapping_token,
                "mapping_decision": e.mapping_decision,
                "target_role": e.target_role,
                "scope": e.provenance_scope,
            }
            for e in outcome.rejected_elements
        ]
    return view


def process_claim(raw_text: str, ordinal: int, references: ReferenceStore,
                  trust_store: dict,
                  policy: AdapterPolicy = AdapterPolicy.STRICT) -> AuditRecord:
    root, security = verify_envelope(raw_text, trust_store)
    if root is None or security.overall_reason in ("malformed_envelope", "missing_envelope_fields"):
        reason = (security.overall_reason if root is not None
                  else Reason.MALFORMED_JSON.value)
        return _terminal_reject(ordinal, reason, security)

    provider = root.get("provider").value  # type: ignore[union-attr]
    record_id = root.get("record_id").value  # type: ignore[union-attr]
    payload = root.get("payload")
    coverage = security.coverage()

    # 未知发行方/坏 MAC：不接受任何字段，但仍输出结构化 UNKNOWN 审计
    if not security.trusted:
        return _security_unknown(ordinal, record_id, provider, payload, security,
                                 references)

    adapter = build_adapter(provider, references, policy)
    conflicts, same_value = adapter.duplicate_report(payload)
    outcomes = adapter.adapt_all(payload, coverage)

    # 冲突重复键：涉及字段直接判重复冲突，绝不“当成一个值”。
    # 重复键记录的是信封绝对指针（/payload/...），字段结果使用 payload 相对指针，
    # 因此两种形式都纳入匹配，避免不同上下文的同名叶子相互误伤。
    conflict_pointers: set[str] = set()
    for conflict in conflicts:
        for occurrence in conflict["occurrences"]:
            absolute = occurrence["value_pointer"]
            conflict_pointers.add(absolute)
            if absolute.startswith("/payload"):
                conflict_pointers.add(absolute[len("/payload"):])
    for target_field, outcome in outcomes.items():
        if outcome.source_pointer in conflict_pointers:
            outcome.decision = FieldDecision.REJECTED
            outcome.reason = Reason.DUPLICATE_CONFLICT
            outcome.accepted_value = None
            outcome.notes.append("重复键取值冲突，拒绝该字段")

    normalized: dict = {}
    field_views: dict[str, dict] = {}
    accepted_empty: list[str] = []
    security_unknown: list[str] = []
    rejected_fields: list[str] = []
    reasons: list[str] = []
    provenance: list[dict] = []

    for name, outcome in outcomes.items():
        field_views[name] = _field_view(outcome)
        provenance.extend(outcome.provenance)
        if outcome.decision in (FieldDecision.ACCEPTED, FieldDecision.PARTIALLY_ACCEPTED):
            normalized[name] = outcome.accepted_value
            # PARTIALLY_ACCEPTED 的字段级 reason 为 NONE（原因落在元素级），不得作为字段原因写入
            if outcome.reason is not Reason.NONE:
                reasons.append(f"{name}:{outcome.reason.value}")
            for element in outcome.rejected_elements:
                reasons.append(f"{name}.{element.value}:{element.reason.value}")
        elif outcome.decision == FieldDecision.ACCEPTED_EMPTY:
            normalized[name] = []
            accepted_empty.append(name)
        elif outcome.decision == FieldDecision.UNKNOWN:
            security_unknown.append(name)
            reasons.append(f"{name}:{outcome.reason.value}")
        else:
            rejected_fields.append(name)
            reasons.append(f"{name}:{outcome.reason.value}")

    if conflicts:
        reasons.extend(f"duplicate_conflict:{c['pointer']}:{c['key']}" for c in conflicts)
    if same_value:
        reasons.extend(f"duplicate_same:{c['pointer']}:{c['key']}" for c in same_value)

    verdict = _record_verdict(outcomes, normalized)
    return AuditRecord(
        ordinal=ordinal, record_id=record_id, provider=provider, verdict=verdict,
        normalized=normalized, fields=field_views, accepted_empty=accepted_empty,
        security_unknown=security_unknown, rejected_fields=rejected_fields,
        reasons=sorted(set(reasons)), duplicate_conflicts=conflicts,
        duplicate_same_value=same_value,
        security={"trusted": security.trusted, "reason": security.overall_reason,
                  "endorsements": [{"scope": e.scope, "valid": e.valid, "reason": e.reason,
                                    "field_paths": sorted(e.field_paths)}
                                   for e in security.endorsements]},
        provenance=provenance,
    )


def _record_verdict(outcomes: dict[str, FieldOutcome], normalized: dict) -> RecordVerdict:
    # subject_id 是必填锚点：缺失/未知/拒绝 -> 整条拒绝
    anchor = outcomes["subject_id"]
    if anchor.decision is not FieldDecision.ACCEPTED:
        return RecordVerdict.REJECTED
    # 可选字段“源层级缺失”是正常缺席，不构成拒绝；只要该字段出现了但内容不被接受，才降级。
    hard = [
        o for name, o in outcomes.items()
        if name != "subject_id"
        and o.decision in (FieldDecision.REJECTED, FieldDecision.UNKNOWN)
        and not (o.decision is FieldDecision.REJECTED
                 and o.reason is Reason.MISSING_SOURCE)
    ]
    if hard:
        return RecordVerdict.PARTIALLY_ACCEPTED
    if any(o.decision is FieldDecision.PARTIALLY_ACCEPTED for o in outcomes.values()):
        return RecordVerdict.PARTIALLY_ACCEPTED
    return RecordVerdict.ACCEPTED


def _terminal_reject(ordinal: int, reason: str,
                     security: SecurityVerdict) -> AuditRecord:
    return AuditRecord(
        ordinal=ordinal, record_id="<unparseable>", provider="<unknown>",
        verdict=RecordVerdict.REJECTED, normalized={}, fields={},
        accepted_empty=[], security_unknown=[], rejected_fields=["<envelope>"],
        reasons=[reason], duplicate_conflicts=[], duplicate_same_value=[],
        security={"trusted": False, "reason": security.overall_reason,
                  "endorsements": [],
                  "parse_location": security.parse_location,
                  "parse_error": security.parse_error},
        provenance=[],
    )


def _security_unknown(ordinal: int, record_id: str, provider: str,
                      payload, security: SecurityVerdict,
                      references: ReferenceStore) -> AuditRecord:
    field_names = ["subject_id", "display_name", "email", "department",
                   "roles", "entitlements", "manager"]
    fields = {
        name: {"decision": FieldDecision.UNKNOWN.value,
               "reason": Reason.SECURITY_UNKNOWN.value,
               "source_pointer": None, "source_location": None,
               "accepted_value": None, "notes": [security.overall_reason]}
        for name in field_names
    }
    return AuditRecord(
        ordinal=ordinal, record_id=record_id, provider=provider,
        verdict=RecordVerdict.REJECTED, normalized={}, fields=fields,
        accepted_empty=[], security_unknown=field_names,
        rejected_fields=[], reasons=[Reason.SECURITY_UNKNOWN.value],
        duplicate_conflicts=[], duplicate_same_value=[],
        security={"trusted": False, "reason": security.overall_reason,
                  "endorsements": [{"scope": e.scope, "valid": e.valid, "reason": e.reason,
                                    "field_paths": sorted(e.field_paths)}
                                   for e in security.endorsements]},
        provenance=[],
    )


def run_batch(raw_claims: Iterable[str], references: ReferenceStore,
              trust_store: dict,
              policy: AdapterPolicy = AdapterPolicy.STRICT) -> BatchResult:
    records: list[AuditRecord] = []
    verdict_counts: Counter = Counter()
    reason_counts: Counter = Counter()
    provider_counts: dict[str, Counter] = defaultdict(Counter)
    mapping_use: Counter = Counter()
    mapping_accept: Counter = Counter()
    mapping_reject: Counter = Counter()
    first_malformed: dict | None = None

    for ordinal, raw in enumerate(raw_claims, start=1):
        try:
            record = process_claim(raw, ordinal, references, trust_store, policy)
        except LocatedParseError as exc:
            if first_malformed is None:
                loc = exc.location.as_dict() if exc.location else None
                first_malformed = {"ordinal": ordinal, "error": str(exc),
                                   "location": loc}
            reason_counts[Reason.MALFORMED_JSON.value] += 1
            verdict_counts[RecordVerdict.REJECTED.value] += 1
            continue
        records.append(record)
        verdict_counts[record.verdict.value] += 1
        provider_counts[record.provider][record.verdict.value] += 1
        for reason in record.reasons:
            reason_counts[reason] += 1
        roles_view = record.fields.get("roles", {})
        # 映射使用统计：接受与被拒元素都计入“实际解释次数”
        for prov in record.provenance:
            if "mapping_token" in prov:
                key = (record.provider, prov["mapping_token"])
                mapping_use[key] += 1
                mapping_accept[key] += 1
        for element in roles_view.get("rejected_elements", []):
            token = element.get("mapping_token")
            if token:
                key = (record.provider, token)
                mapping_use[key] += 1
                mapping_reject[key] += 1
        if first_malformed is None and any(
                r == Reason.MALFORMED_JSON.value for r in record.reasons):
            first_malformed = {"ordinal": ordinal, "record_id": record.record_id,
                               "reasons": record.reasons,
                               "location": record.security.get("parse_location"),
                               "error": record.security.get("parse_error")}

    return BatchResult(
        records=records, verdict_counts=verdict_counts, reason_counts=reason_counts,
        provider_counts={p: Counter(c) for p, c in provider_counts.items()},
        mapping_use=mapping_use, mapping_accept=mapping_accept,
        mapping_reject=mapping_reject, first_malformed=first_malformed,
    )


def load_runtime(reference_dir: str | Path):
    references = load_reference_store(reference_dir)
    trust_store = load_trust_store(reference_dir)
    return references, trust_store
