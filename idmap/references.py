"""独立参考对象加载器。

固定枚举、跨版本映射、合成发行方信任材料均位于 reference/*.json，
代码只做加载与校验，不内嵌任何角色取值，满足“独立参考枚举小对象”的隔离要求。
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path


class MappingDecision(str, Enum):
    DIRECT = "direct"
    CROSS_VERSION = "cross_version"
    FORBIDDEN = "forbidden"
    MISSING = "missing"
    UNDECLARED = "undeclared"  # 参考对象完全没有登记的源 token


@dataclass(frozen=True)
class RoleDef:
    name: str
    label: str
    is_management: bool


@dataclass(frozen=True)
class MappingEntry:
    source_token: str
    target_role: str | None
    decision: MappingDecision
    from_version: str | None
    note: str


@dataclass(frozen=True)
class MissingEntry:
    source_token: str
    reason: str


@dataclass(frozen=True)
class IssuerTrust:
    issuer_id: str
    provider: str
    expected_audience: str
    secret: bytes  # 已解码的合成 HMAC 密钥


@dataclass(frozen=True)
class ReferenceStore:
    enum_version: str
    roles: tuple[RoleDef, ...]
    management_roles: frozenset[str]
    # provider -> token -> MappingEntry（含 missing 条目，统一为一张处置表）
    mappings: dict[str, dict[str, MappingEntry]]
    role_paths: dict[str, str]
    missing_notes: dict[str, dict[str, str]]

    def role_names(self) -> frozenset[str]:
        return frozenset(r.name for r in self.roles)

    def is_management(self, role_name: str) -> bool:
        return role_name in self.management_roles

    def resolve(self, provider: str, source_token: str) -> MappingEntry:
        table = self.mappings.get(provider)
        if table is None:
            raise KeyError(f"参考对象中没有发行提供方 {provider!r}")
        entry = table.get(source_token)
        if entry is not None:
            return entry
        return MappingEntry(source_token, None, MappingDecision.UNDECLARED, None,
                            "参考对象未登记的源 token，按固定枚举缺失处理")

    def replace_mapping(self, provider: str, source_token: str,
                        decision: MappingDecision, target_role: str | None) -> "ReferenceStore":
        """返回仅替换单一映射条目的新参考对象（钉版 r0 保持不可变）。"""
        old = self.resolve(provider, source_token)
        new_entry = MappingEntry(source_token, target_role, decision, old.from_version,
                                 old.note + " [实验替换]")
        new_table = dict(self.mappings[provider])
        new_table[source_token] = new_entry
        return replace(self, mappings={**self.mappings, provider: new_table})


def _read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_reference_store(reference_dir: str | Path) -> ReferenceStore:
    reference_dir = Path(reference_dir)
    enum_doc = _read_json(reference_dir / "role_enum.json")
    map_doc = _read_json(reference_dir / "role_mappings.json")

    roles = tuple(
        RoleDef(r["name"], r["label"], bool(r["is_management"]))
        for r in enum_doc["roles"]
    )
    role_names = {r.name for r in roles}
    declared_management = set(enum_doc["management_roles"])
    actual_management = {r.name for r in roles if r.is_management}
    if declared_management != actual_management:
        raise ValueError("role_enum.json 管理角色标记不一致")

    mappings: dict[str, dict[str, MappingEntry]] = {}
    role_paths: dict[str, str] = {}
    missing_notes: dict[str, dict[str, str]] = {}
    for provider, block in map_doc["providers"].items():
        table: dict[str, MappingEntry] = {}
        for raw in block["mappings"]:
            decision = MappingDecision(raw["decision"])
            target = raw["target_role"]
            if decision in (MappingDecision.DIRECT, MappingDecision.CROSS_VERSION):
                if target not in role_names:
                    raise ValueError(
                        f"{provider} 映射 {raw['source_token']} 指向枚举外角色 {target!r}")
            elif target is not None:
                raise ValueError(f"{provider} 禁止类映射不得携带目标角色: {raw}")
            entry = MappingEntry(raw["source_token"], target, decision,
                                 raw.get("from_version"), raw.get("note", ""))
            if entry.source_token in table:
                raise ValueError(f"{provider} 映射表出现重复 token {entry.source_token}")
            table[entry.source_token] = entry
        notes: dict[str, str] = {}
        for raw in block.get("missing", []):
            if raw["source_token"] in table:
                raise ValueError(f"{provider} missing 与 mappings 登记冲突: {raw['source_token']}")
            table[raw["source_token"]] = MappingEntry(
                raw["source_token"], None, MappingDecision.MISSING, None, raw["reason"])
            notes[raw["source_token"]] = raw["reason"]
        mappings[provider] = table
        role_paths[provider] = block["role_path"]
        missing_notes[provider] = notes

    return ReferenceStore(
        enum_version=enum_doc["version"],
        roles=roles,
        management_roles=frozenset(declared_management),
        mappings=mappings,
        role_paths=role_paths,
        missing_notes=missing_notes,
    )


def load_trust_store(reference_dir: str | Path) -> dict[str, IssuerTrust]:
    reference_dir = Path(reference_dir)
    doc = _read_json(reference_dir / "issuers.json")
    store: dict[str, IssuerTrust] = {}
    for raw in doc["issuers"]:
        store[raw["issuer_id"]] = IssuerTrust(
            issuer_id=raw["issuer_id"],
            provider=raw["provider"],
            expected_audience=raw["expected_audience"],
            secret=base64.b64decode(raw["secret"]),
        )
    return store
