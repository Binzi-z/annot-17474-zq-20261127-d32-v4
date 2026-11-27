"""确定性合成声明生成器（60000 条，覆盖题面全部异常类）。

异常类别（每条记录零或一种注入，分布由固定随机种子决定，可逐行复验）：
* empty_list          合法空角色集合（在签注范围内 -> ACCEPTED_EMPTY）
* duplicate_same      重复键同值（去重，留审计痕迹）
* duplicate_conflict  重复键冲突（字段拒绝）
* empty_marker        null / "" / "-" 空标记
* malformed           原始 JSON 格式错误（带首次偏离定位）
* same_name_diff_type 同名不同类型（roles 写成对象/字符串）
* bad_mac             篡改后的坏签注（security_unknown）
* unknown_issuer      非信任发行方
* audience_mismatch   受众不符
* cross_context_shard 角色分片 scope 与签注 scope 不一致（禁止跨上下文继承）
* forbidden_token     旧管理口径 token（禁止强转 admin）
* missing_token       参考对象 missing 条目
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass
from pathlib import Path

from idmap.references import IssuerTrust, load_trust_store
from idmap.security import sign_endorsement

ALPHA_TOKENS = ["viewer", "editor", "operator", "auditor", "admin",
                "legacy_viewer", "legacy_editor", "legacy_admin",
                "guest", "superuser", "root"]
BETA_TOKENS = ["view", "edit", "ops", "audit", "administrator",
               "legacy_owner", "member", "billing"]

ANOMALIES = (
    "empty_list", "duplicate_same", "duplicate_conflict", "empty_marker",
    "malformed", "same_name_diff_type", "bad_mac", "unknown_issuer",
    "audience_mismatch", "cross_context_shard", "forbidden_token", "missing_token",
)


@dataclass(frozen=True)
class GeneratedClaim:
    record_id: str
    provider: str
    anomaly: str | None
    raw_text: str


def _alpha_payload(idx: int, roles: list[str], anomaly: str | None) -> dict:
    payload = {
        "subject_id": f"alpha-user-{idx:06d}",
        "display_name": f"Alpha User {idx}",
        "email": f"user{idx}@alpha.example",
        "department": "engineering",
        "entitlements": ["vpn", "repo-read"],
        "manager": {"id": f"alpha-mgr-{idx % 97:04d}", "name": f"Mgr {idx % 97}"},
        "roles": roles,
    }
    if anomaly == "empty_list":
        payload["roles"] = []
    if anomaly == "empty_marker":
        payload["email"] = "-"
        payload["department"] = None
    return payload


def _beta_payload(idx: int, roles: list[str], anomaly: str | None) -> dict:
    payload = {
        "identity": {
            "id": f"beta-user-{idx:06d}",
            "name": f"Beta User {idx}",
            "contact": {"email": f"user{idx}@beta.example"},
            "department": "finance",
            "manager": {"id": f"beta-mgr-{idx % 89:04d}", "name": f"Lead {idx % 89}"},
        },
        "access": {
            "entitlements": ["billing-read", "dashboard"],
            "roles": roles,
        },
    }
    if anomaly == "empty_list":
        payload["access"]["roles"] = []
    if anomaly == "empty_marker":
        payload["identity"]["name"] = ""
        payload["identity"]["contact"]["email"] = "n/a"
    return payload


def _field_paths(provider: str, anomaly: str | None) -> list[str]:
    if provider == "alpha":
        paths = ["/subject_id", "/display_name", "/email", "/department",
                 "/entitlements", "/manager", "/roles"]
        if anomaly == "cross_context_shard":
            paths.append("/role_shards")
        return paths
    paths = ["/identity/id", "/identity/name", "/identity/contact/email",
             "/identity/department", "/identity/manager",
             "/access/entitlements", "/access/roles"]
    if anomaly == "cross_context_shard":
        paths.append("/access/role_shards")
    return paths


def _inject_duplicate(text: str, provider: str, conflict: bool) -> str:
    # 紧凑 JSON 无空格；把新出现的键放在前面、原始值保留为最后一次出现，
    # 这样 HMAC 快照（取最后值）仍然有效，冲突完全交给位置解析器判定。
    if provider == "alpha":
        needle = '"department":"engineering"'
        extra = '"department":"sales"' if conflict else '"department":"engineering"'
        replacement = extra + ", " + needle
    else:
        needle = '"department":"finance"'
        extra = '"department":"ops"' if conflict else '"department":"finance"'
        replacement = extra + ", " + needle
    return text.replace(needle, replacement, 1)


def _inject_type_mismatch(payload: dict, provider: str) -> None:
    if provider == "alpha":
        payload["roles"] = {"role": "viewer"}  # 数组位置写成对象
    else:
        payload["access"]["roles"] = "viewer"  # 数组位置写成标量


def _inject_shards(payload: dict, provider: str, cross_context: bool) -> None:
    if provider == "alpha":
        payload["role_shards"] = [
            {"scope": "scope-0", "values": ["viewer"]},
            {"scope": "scope-9" if cross_context else "scope-0",
             "values": ["operator"]},
        ]
    else:
        payload["access"]["role_shards"] = [
            {"scope": "scope-0", "values": ["view"]},
            {"scope": "scope-9" if cross_context else "scope-0",
             "values": ["ops"]},
        ]


def generate_corpus(*, reference_dir: str | Path, total: int = 60000,
                    seed: int = 20261128) -> list[GeneratedClaim]:
    trust_store = load_trust_store(reference_dir)
    rng = random.Random(seed)
    claims: list[GeneratedClaim] = []
    half = total // 2

    for ordinal in range(1, total + 1):
        provider = "alpha" if ordinal <= half else "beta"
        local_idx = ordinal if provider == "alpha" else ordinal - half
        # 约 30% 记录携带异常，异常类别等概率轮换
        anomaly: str | None = None
        if rng.random() < 0.30:
            anomaly = ANOMALIES[(ordinal - 1) % len(ANOMALIES)]

        token_pool = ALPHA_TOKENS if provider == "alpha" else BETA_TOKENS
        roles = [rng.choice(token_pool) for _ in range(rng.randint(1, 3))]
        if anomaly == "forbidden_token":
            roles = ["legacy_admin"] if provider == "alpha" else ["legacy_owner"]
        if anomaly == "missing_token":
            roles = ["guest"] if provider == "alpha" else ["member"]

        payload = (_alpha_payload(local_idx, list(roles), anomaly)
                   if provider == "alpha"
                   else _beta_payload(local_idx, list(roles), anomaly))
        if anomaly == "same_name_diff_type":
            _inject_type_mismatch(payload, provider)
        if anomaly == "cross_context_shard":
            _inject_shards(payload, provider, cross_context=True)

        issuer_id = f"iss-{provider}-1"
        aud = "target-identity-gateway"
        record_id = f"{provider.upper()}-{local_idx:06d}"
        if anomaly == "unknown_issuer":
            issuer_id = "iss-rogue-1"
        if anomaly == "audience_mismatch":
            aud = "other-audience"

        field_paths = _field_paths(provider, anomaly)
        trust = trust_store[issuer_id]
        mac = sign_endorsement(
            trust=trust, iss=issuer_id, aud=aud, provider=provider,
            record_id=record_id, scope="scope-0", field_paths=field_paths,
            payload=payload,
        )
        if anomaly == "bad_mac":
            mac = "0" * len(mac)  # 故意破坏 MAC

        envelope = {
            "iss": issuer_id, "aud": aud, "provider": provider,
            "record_id": record_id, "payload": payload,
            "endorsements": [{"scope": "scope-0", "field_paths": field_paths, "mac": mac}],
        }
        text = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
        if anomaly in ("duplicate_same", "duplicate_conflict"):
            text = _inject_duplicate(text, provider,
                                     conflict=(anomaly == "duplicate_conflict"))
        if anomaly == "malformed":
            # 在确定位置截断，制造可定位的格式错误
            text = text[: max(20, len(text) // 2)] + " @@"

        claims.append(GeneratedClaim(record_id, provider, anomaly, text))
    return claims


def write_corpus(claims: list[GeneratedClaim], out_path: str | Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for claim in claims:
            fh.write(claim.raw_text + "\n")
    meta_path = out_path.with_suffix(".meta.json")
    with meta_path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump([{"record_id": c.record_id, "provider": c.provider,
                    "anomaly": c.anomaly} for c in claims],
                  fh, ensure_ascii=False, indent=2)
