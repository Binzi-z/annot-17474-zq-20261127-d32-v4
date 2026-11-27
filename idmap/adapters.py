"""两个模拟身份提供方的适配层。

* AlphaProvider   —— alpha v1 扁平格式（payload 顶层标量 + 顶层 roles / role_shards）
* BetaProvider    —— beta v2 嵌套格式（identity / access 子树，roles 位于 /access/roles）

共同规则：
1. 角色标签仅在“固定枚举成员 + 参考映射显式允许(direct/cross_version)”时写入；
2. 派生字段每个值都携带确定来源指针/位置，禁止跨上下文继承（嵌套子树只读自身）；
3. 同名字段类型不符、重复键冲突、空标记、空列表分别给出不同裁决；
4. 角色分片仅在同一签注 scope 内组合，跨 scope 不合并、不继承；
5. StrictAdapterPolicy 为正式口径；NaiveCompatPolicy 故意把禁止的旧来源强转为新管理角色，
   仅供穷举交叉检查证明反例会被捕获，生产路径绝不使用。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .located_json import LocatedNode
from .references import MappingDecision, MappingEntry, ReferenceStore
from .schema import EMPTY_MARKERS, FieldDecision, FieldType, Reason


class AdapterPolicy(str, Enum):
    STRICT = "strict"        # 正式口径：forbidden/missing/undeclared 一律拒绝
    NAIVE_COMPAT = "naive"   # 反例口径：把旧管理类 token 强转为目标 admin


@dataclass
class ElementResult:
    accepted: bool
    value: object
    reason: Reason
    detail: str
    source_pointer: str
    source_location: dict[str, int] | None
    mapping_token: str | None = None
    mapping_decision: str | None = None
    target_role: str | None = None
    provenance_scope: str | None = None


@dataclass
class FieldOutcome:
    target_field: str
    decision: FieldDecision
    reason: Reason
    source_pointer: str | None
    source_location: dict[str, int] | None
    accepted_value: object = None
    rejected_elements: list[ElementResult] = field(default_factory=list)
    provenance: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ScalarSpec:
    target_field: str
    field_type: FieldType
    pointers: tuple[str, ...]  # 按上下文顺序的候选指针；不同上下文不得回退继承


# 固定的源 -> 目标字段计划（provider 各自独立，禁止跨上下文借用）
ALPHA_SCALAR_SPECS: tuple[ScalarSpec, ...] = (
    ScalarSpec("subject_id", FieldType.STRING, ("/subject_id",)),
    ScalarSpec("display_name", FieldType.STRING, ("/display_name",)),
    ScalarSpec("email", FieldType.STRING, ("/email",)),
    ScalarSpec("department", FieldType.STRING, ("/department",)),
    ScalarSpec("entitlements", FieldType.STRING_LIST, ("/entitlements",)),
    ScalarSpec("manager", FieldType.OBJECT, ("/manager",)),
)

BETA_SCALAR_SPECS: tuple[ScalarSpec, ...] = (
    ScalarSpec("subject_id", FieldType.STRING, ("/identity/id",)),
    ScalarSpec("display_name", FieldType.STRING, ("/identity/name",)),
    ScalarSpec("email", FieldType.STRING, ("/identity/contact/email",)),
    ScalarSpec("department", FieldType.STRING, ("/identity/department",)),
    ScalarSpec("entitlements", FieldType.STRING_LIST, ("/access/entitlements",)),
    ScalarSpec("manager", FieldType.OBJECT, ("/identity/manager",)),
)


def _provenance(node: LocatedNode, *, target_field: str, scope: str | None,
                extra: dict | None = None) -> dict:
    pointer = node.pointer
    item = {
        "target_field": target_field,
        "source_pointer": pointer,  # 信封内绝对指针（含 /payload 前缀）
        "payload_pointer": pointer[len("/payload"):] if pointer.startswith("/payload") else pointer,
        "source_location": node.location.as_dict(),
        "source_kind": node.kind,
    }
    if scope is not None:
        item["endorsement_scope"] = scope
    if extra:
        item.update(extra)
    return item


def _is_empty_marker(node: LocatedNode) -> bool:
    if node.kind == "null":
        return True
    if node.kind == "string" and node.value.strip().lower() in EMPTY_MARKERS:
        return True
    return False


class BaseAdapter:
    provider: str
    role_pointer: str
    shard_pointer: str
    scalar_specs: tuple[ScalarSpec, ...]

    def __init__(self, references: ReferenceStore, policy: AdapterPolicy = AdapterPolicy.STRICT):
        self.refs = references
        self.policy = policy

    # ---- 角色映射 ------------------------------------------------------
    def map_role_token(self, token: str) -> tuple[FieldDecision, Reason, MappingEntry]:
        entry = self.refs.resolve(self.provider, token)
        if entry.decision in (MappingDecision.DIRECT, MappingDecision.CROSS_VERSION):
            return FieldDecision.ACCEPTED, Reason.NONE, entry
        if entry.decision == MappingDecision.FORBIDDEN:
            if self.policy is AdapterPolicy.NAIVE_COMPAT and self._looks_legacy_admin(token):
                # 反例口径：显式禁止的旧管理来源被强行升级为目标 admin
                fake = MappingEntry(token, "admin", entry.decision, entry.from_version,
                                    entry.note + " [NAIVE 强转，仅用于反例]")
                return FieldDecision.ACCEPTED, Reason.FORBIDDEN_MAPPING, fake
            return FieldDecision.REJECTED, Reason.FORBIDDEN_MAPPING, entry
        if entry.decision == MappingDecision.MISSING:
            return FieldDecision.REJECTED, Reason.NOT_IN_ENUM, entry
        return FieldDecision.REJECTED, Reason.NOT_IN_ENUM, entry

    @staticmethod
    def _looks_legacy_admin(token: str) -> bool:
        head = token.lower()
        return any(mark in head for mark in ("admin", "owner", "root", "super"))

    # ---- 标量 / 普通列表 / 对象 --------------------------------------
    def adapt_scalar(self, payload: LocatedNode, spec: ScalarSpec,
                     coverage: dict[str, object]) -> FieldOutcome:
        pointer = spec.pointers[0]  # 每个目标字段在本 provider 只有唯一合法上下文
        scope = coverage.get(pointer)  # type: ignore[arg-type]
        scope_name = scope.scope if scope is not None else None  # type: ignore[union-attr]
        node = payload.lookup(pointer)
        if node is None:
            return FieldOutcome(spec.target_field, FieldDecision.REJECTED,
                                Reason.MISSING_SOURCE, pointer, None)
        # 空标记（null/空串/占位符）优先于类型检查：null 与期望的 string/object 类型不同，
        # 但它表达的是“空”而不是结构性类型错误，必须记为 empty_marker。
        if _is_empty_marker(node):
            return FieldOutcome(spec.target_field, FieldDecision.REJECTED,
                                Reason.EMPTY_MARKER, pointer, node.location.as_dict())
        # 同名不同类型：解析得到的节点类型与 schema 期望不符
        if not self._kind_matches(node, spec.field_type):
            return FieldOutcome(spec.target_field, FieldDecision.REJECTED,
                                Reason.TYPE_MISMATCH, pointer, node.location.as_dict(),
                                notes=[f"源类型 {node.kind} 与目标 {spec.field_type.value} 不兼容"])
        if spec.field_type in (FieldType.STRING, FieldType.OBJECT):
            if scope is None:
                return FieldOutcome(spec.target_field, FieldDecision.UNKNOWN,
                                    Reason.OUT_OF_ENDORSEMENT_SCOPE, pointer,
                                    node.location.as_dict())
            value = node.raw()
            return FieldOutcome(spec.target_field, FieldDecision.ACCEPTED, Reason.NONE,
                                pointer, node.location.as_dict(), accepted_value=value,
                                provenance=[_provenance(node, target_field=spec.target_field,
                                                        scope=scope_name)])
        if spec.field_type == FieldType.STRING_LIST:
            return self._adapt_string_list(payload, pointer, node, scope_name, spec.target_field)
        raise AssertionError("未覆盖的字段类型")

    def _adapt_string_list(self, payload: LocatedNode, pointer: str, node: LocatedNode,
                           scope_name: str | None, target_field: str) -> FieldOutcome:
        if node.kind == "array" and len(node.value) == 0:
            if scope_name is None:
                return FieldOutcome(target_field, FieldDecision.UNKNOWN,
                                    Reason.OUT_OF_ENDORSEMENT_SCOPE, pointer,
                                    node.location.as_dict())
            # 合法空集合：显式空列表且在签注范围内
            return FieldOutcome(target_field, FieldDecision.ACCEPTED_EMPTY, Reason.NONE,
                                pointer, node.location.as_dict(), accepted_value=[],
                                provenance=[_provenance(node, target_field=target_field,
                                                        scope=scope_name)])
        accepted: list[str] = []
        rejected: list[ElementResult] = []
        provenance: list[dict] = []
        seen: set[str] = set()
        for item in node.value:
            if item.kind != "string":
                rejected.append(ElementResult(False, item.raw(), Reason.TYPE_MISMATCH,
                                              "列表元素不是字符串", item.pointer,
                                              item.location.as_dict()))
                continue
            if _is_empty_marker(item):
                rejected.append(ElementResult(False, item.value, Reason.EMPTY_MARKER,
                                              "空标记不是合法权限", item.pointer,
                                              item.location.as_dict()))
                continue
            if item.value in seen:
                rejected.append(ElementResult(False, item.value, Reason.DUPLICATE_ELEMENT,
                                              "重复元素去重丢弃", item.pointer,
                                              item.location.as_dict()))
                continue
            seen.add(item.value)
            accepted.append(item.value)
            provenance.append(_provenance(item, target_field=target_field, scope=scope_name))
        if scope_name is None:
            return FieldOutcome(target_field, FieldDecision.UNKNOWN,
                                Reason.OUT_OF_ENDORSEMENT_SCOPE, pointer, node.location.as_dict(),
                                rejected_elements=rejected)
        if rejected and accepted:
            return FieldOutcome(target_field, FieldDecision.PARTIALLY_ACCEPTED, Reason.NONE,
                                pointer, node.location.as_dict(), accepted_value=accepted,
                                rejected_elements=rejected, provenance=provenance)
        if rejected and not accepted:
            return FieldOutcome(target_field, FieldDecision.REJECTED, Reason.TYPE_MISMATCH,
                                pointer, node.location.as_dict(), rejected_elements=rejected)
        return FieldOutcome(target_field, FieldDecision.ACCEPTED, Reason.NONE,
                            pointer, node.location.as_dict(), accepted_value=accepted,
                            provenance=provenance)

    @staticmethod
    def _kind_matches(node: LocatedNode, field_type: FieldType) -> bool:
        if field_type == FieldType.STRING:
            return node.kind == "string"
        if field_type == FieldType.OBJECT:
            return node.kind == "object"
        if field_type in (FieldType.STRING_LIST, FieldType.ROLE_LIST):
            return node.kind == "array"
        return False

    # ---- 角色：枚举校验 + 同 scope 分片组合 ---------------------------
    def adapt_roles(self, payload: LocatedNode,
                    coverage: dict[str, object]) -> FieldOutcome:
        role_node = payload.lookup(self.role_pointer)
        shard_node = payload.lookup(self.shard_pointer)
        # 以“签注 scope”为单位收集角色元素；跨 scope 不做分片组合
        buckets: dict[str, list[ElementResult]] = {}
        rejected: list[ElementResult] = []
        provenance: list[dict] = []
        source_locations: list[dict[str, int]] = []
        empty_role_list = False

        if role_node is not None:
            if _is_empty_marker(role_node):
                if coverage.get(self.role_pointer) is None:
                    return FieldOutcome("roles", FieldDecision.UNKNOWN,
                                        Reason.OUT_OF_ENDORSEMENT_SCOPE,
                                        self.role_pointer, role_node.location.as_dict())
                return FieldOutcome("roles", FieldDecision.REJECTED, Reason.EMPTY_MARKER,
                                    self.role_pointer, role_node.location.as_dict(),
                                    notes=["roles 为空标记，不是合法空集合"])
            if role_node.kind != "array":
                return FieldOutcome("roles", FieldDecision.REJECTED, Reason.TYPE_MISMATCH,
                                    self.role_pointer, role_node.location.as_dict(),
                                    notes=["roles 必须是数组"])
            source_locations.append(role_node.location.as_dict())
            scope = coverage.get(self.role_pointer)  # type: ignore[arg-type]
            scope_name = scope.scope if scope is not None else None  # type: ignore[union-attr]
            if len(role_node.value) == 0:
                empty_role_list = True
            else:
                for item in role_node.value:
                    self._ingest_role_element(item, scope_name, buckets, rejected, provenance)

        if shard_node is not None:
            if shard_node.kind != "array":
                return FieldOutcome("roles", FieldDecision.REJECTED, Reason.TYPE_MISMATCH,
                                    self.shard_pointer, shard_node.location.as_dict(),
                                    notes=["role_shards 必须是数组"])
            source_locations.append(shard_node.location.as_dict())
            for shard in shard_node.value:
                # 每个分片自带 scope 指针，必须与覆盖该路径的签注 scope 一致才允许组合
                shard_scope_node = shard.get("scope") if shard.kind == "object" else None
                values_node = shard.get("values") if shard.kind == "object" else None
                if shard_scope_node is None or values_node is None or values_node.kind != "array":
                    rejected.append(ElementResult(False, shard.raw(), Reason.TYPE_MISMATCH,
                                                  "角色分片结构畸形", shard.pointer,
                                                  shard.location.as_dict()))
                    continue
                shard_scope = shard_scope_node.value
                covered = coverage.get(self.shard_pointer)  # type: ignore[arg-type]
                covered_scope = covered.scope if covered is not None else None  # type: ignore[union-attr]
                if covered_scope is None or covered_scope != shard_scope:
                    # 禁止跨上下文继承：分片 scope 与签注 scope 不一致，整片拒绝
                    for item in values_node.value:
                        rejected.append(ElementResult(False, item.raw(),
                                                      Reason.CROSS_CONTEXT,
                                                      f"分片 scope {shard_scope} 不在签注 {covered_scope} 内",
                                                      item.pointer, item.location.as_dict()))
                    continue
                for item in values_node.value:
                    self._ingest_role_element(item, shard_scope, buckets, rejected, provenance)

        # 同 scope 内组合后再跨 scope 取并集；每个目标角色保留全部来源
        accepted_roles: list[str] = []
        per_scope_notes: list[str] = []
        seen_roles: set[str] = set()
        for scope_name, elements in sorted(buckets.items()):
            scoped: list[str] = []
            for element in elements:
                if not element.accepted:
                    continue
                role = element.target_role
                if role in scoped:
                    rejected.append(ElementResult(False, element.value,
                                                  Reason.DUPLICATE_ELEMENT,
                                                  f"scope {scope_name} 内重复角色去重",
                                                  element.source_pointer,
                                                  element.source_location))
                    continue
                scoped.append(role)  # type: ignore[arg-type]
                if role not in seen_roles:
                    seen_roles.add(role)  # type: ignore[arg-type]
                    accepted_roles.append(role)  # type: ignore[arg-type]
            if scoped:
                per_scope_notes.append(f"{scope_name}: {','.join(scoped)}")

        if not role_node and not shard_node:
            return FieldOutcome("roles", FieldDecision.REJECTED, Reason.MISSING_SOURCE,
                                self.role_pointer, None)
        if empty_role_list and not accepted_roles and not rejected:
            scope = coverage.get(self.role_pointer)  # type: ignore[arg-type]
            if scope is None:
                return FieldOutcome("roles", FieldDecision.UNKNOWN,
                                    Reason.OUT_OF_ENDORSEMENT_SCOPE, self.role_pointer,
                                    role_node.location.as_dict())
            return FieldOutcome("roles", FieldDecision.ACCEPTED_EMPTY, Reason.NONE,
                                self.role_pointer, role_node.location.as_dict(),
                                accepted_value=[],
                                provenance=[_provenance(role_node, target_field="roles",
                                                         scope=scope.scope)])  # type: ignore[union-attr]
        if rejected and accepted_roles:
            decision = FieldDecision.PARTIALLY_ACCEPTED
        elif rejected and not accepted_roles:
            decision = FieldDecision.REJECTED
        else:
            decision = FieldDecision.ACCEPTED
        # 字段整体被拒时，原因不能停留在 NONE：取元素级原因中最具体的一个作为字段原因
        field_reason = Reason.NONE
        if decision is FieldDecision.REJECTED and rejected:
            priority = (
                Reason.TYPE_MISMATCH, Reason.CROSS_CONTEXT,
                Reason.OUT_OF_ENDORSEMENT_SCOPE, Reason.FORBIDDEN_MAPPING,
                Reason.NOT_IN_ENUM, Reason.EMPTY_MARKER,
            )
            present = {e.reason for e in rejected}
            field_reason = next((r for r in priority if r in present), rejected[0].reason)
        notes = []
        if per_scope_notes:
            notes.append(Reason.COMBINED_SHARDS.value + " -> " + " | ".join(per_scope_notes))
        return FieldOutcome("roles", decision, field_reason,
                            self.role_pointer,
                            source_locations[0] if source_locations else None,
                            accepted_value=accepted_roles,
                            rejected_elements=rejected, provenance=provenance, notes=notes)

    def _ingest_role_element(self, item: LocatedNode, scope_name: str | None,
                             buckets: dict[str, list[ElementResult]],
                             rejected: list[ElementResult],
                             provenance: list[dict]) -> None:
        if item.kind != "string":
            rejected.append(ElementResult(False, item.raw(), Reason.TYPE_MISMATCH,
                                          "角色 token 不是字符串", item.pointer,
                                          item.location.as_dict()))
            return
        if _is_empty_marker(item):
            rejected.append(ElementResult(False, item.value, Reason.EMPTY_MARKER,
                                          "空标记不能写成角色枚举", item.pointer,
                                          item.location.as_dict()))
            return
        if scope_name is None:
            rejected.append(ElementResult(False, item.value,
                                          Reason.OUT_OF_ENDORSEMENT_SCOPE,
                                          "角色不在任何有效签注范围内", item.pointer,
                                          item.location.as_dict()))
            return
        decision, reason, entry = self.map_role_token(item.value)
        result = ElementResult(
            accepted=decision == FieldDecision.ACCEPTED,
            value=item.value,
            reason=reason if decision != FieldDecision.ACCEPTED else Reason.NONE,
            detail=entry.note,
            source_pointer=item.pointer,
            source_location=item.location.as_dict(),
            mapping_token=item.value,
            mapping_decision=entry.decision.value,
            target_role=entry.target_role,
            provenance_scope=scope_name,
        )
        if result.accepted:
            buckets.setdefault(scope_name, []).append(result)
            provenance.append(_provenance(
                item, target_field="roles", scope=scope_name,
                extra={"mapping_token": item.value,
                       "mapping_decision": entry.decision.value,
                       "target_role": entry.target_role,
                       "management": self.refs.is_management(entry.target_role)}))
        else:
            rejected.append(result)

    # ---- 重复键检查（冲突与同值都留痕，绝不静默当成一个值） ----------
    def duplicate_report(self, payload: LocatedNode) -> tuple[list[dict], list[dict]]:
        conflicts: list[dict] = []
        same_value: list[dict] = []

        def walk(node: LocatedNode) -> None:
            if node.kind == "object":
                for dup in node.duplicates:
                    entry = {
                        "pointer": node.pointer or "/",
                        "key": dup.key,
                        "occurrences": dup.occurrences,
                    }
                    if dup.conflict:
                        entry["reason"] = Reason.DUPLICATE_CONFLICT.value
                        conflicts.append(entry)
                    else:
                        entry["reason"] = Reason.DUPLICATE_ELEMENT.value
                        same_value.append(entry)
                for _, child in node.entries or []:
                    walk(child)
            elif node.kind == "array":
                for child in node.value:
                    walk(child)

        walk(payload)
        return conflicts, same_value

    def duplicate_conflicts(self, payload: LocatedNode) -> list[dict]:
        return self.duplicate_report(payload)[0]

    def adapt_all(self, payload: LocatedNode,
                  coverage: dict[str, object]) -> dict[str, FieldOutcome]:
        outcomes: dict[str, FieldOutcome] = {}
        for spec in self.scalar_specs:
            outcomes[spec.target_field] = self.adapt_scalar(payload, spec, coverage)
        outcomes["roles"] = self.adapt_roles(payload, coverage)
        return outcomes


class AlphaAdapter(BaseAdapter):
    provider = "alpha"
    role_pointer = "/roles"
    shard_pointer = "/role_shards"
    scalar_specs = ALPHA_SCALAR_SPECS


class BetaAdapter(BaseAdapter):
    provider = "beta"
    role_pointer = "/access/roles"
    shard_pointer = "/access/role_shards"
    scalar_specs = BETA_SCALAR_SPECS


def build_adapter(provider: str, references: ReferenceStore,
                  policy: AdapterPolicy = AdapterPolicy.STRICT) -> BaseAdapter:
    if provider == "alpha":
        return AlphaAdapter(references, policy)
    if provider == "beta":
        return BetaAdapter(references, policy)
    raise KeyError(f"未知 provider {provider!r}")
