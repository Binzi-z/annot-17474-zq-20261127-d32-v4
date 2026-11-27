"""合成 HMAC 字段签注的生成与验真（纯标准库 hmac/hashlib）。

声明信封::

    {
      "iss": "iss-alpha-1", "aud": "target-identity-gateway",
      "provider": "alpha", "record_id": "...",
      "payload": { ... 真实属性 ... },
      "endorsements": [
        {"scope": "scope-0", "field_paths": ["/subject_id", "/roles", ...],
         "mac": "hex"}
      ]
    }

MAC 输入使用确定性规范化 JSON（sort_keys + 无空白），覆盖
(iss, aud, provider, record_id, scope, field_paths, payload 对应子树)。
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass

from .located_json import LocatedNode, LocatedParseError, parse_located
from .references import IssuerTrust

DIGEST = "sha256"


def canonical_json(value: object) -> bytes:
    """确定性规范化：键排序、无多余空白、无多余转义。"""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _subtree(node: LocatedNode, pointer: str) -> object:
    if pointer == "":
        return node.raw()
    found = node.lookup(pointer)
    if found is None:
        raise KeyError(f"签注字段路径在 payload 中不存在: {pointer}")
    return found.raw()


def sign_endorsement(*, trust: IssuerTrust, iss: str, aud: str, provider: str,
                     record_id: str, scope: str, field_paths: list[str],
                     payload: dict) -> str:
    """对单个字段签注计算合成 HMAC。payload 为普通 dict（生成侧使用）。"""
    snapshot = {p: _pointer_from_dict(payload, p) for p in field_paths}
    base = {
        "iss": iss, "aud": aud, "provider": provider, "record_id": record_id,
        "scope": scope, "field_paths": sorted(field_paths), "snapshot": snapshot,
    }
    return hmac.new(trust.secret, canonical_json(base), hashlib.sha256).hexdigest()


def _pointer_from_dict(payload: dict, pointer: str) -> object:
    if pointer == "":
        return payload
    cur: object = payload
    for token in [t.replace("~1", "/").replace("~0", "~")
                  for t in pointer.split("/")[1:]]:
        if isinstance(cur, dict):
            cur = cur[token]
        elif isinstance(cur, list):
            cur = cur[int(token)]
        else:
            raise KeyError(pointer)
    return cur


@dataclass(frozen=True)
class EndorsementCheck:
    scope: str
    field_paths: frozenset[str]
    valid: bool
    reason: str  # none / bad_mac / unknown_issuer / audience_mismatch / provider_mismatch


@dataclass(frozen=True)
class SecurityVerdict:
    trusted: bool
    overall_reason: str  # none / unknown_issuer / audience_mismatch / provider_mismatch / bad_mac / malformed_envelope / missing_envelope_fields
    endorsements: tuple[EndorsementCheck, ...]
    parse_location: dict | None = None
    parse_error: str | None = None

    def coverage(self) -> dict[str, EndorsementCheck]:
        """field_path -> 覆盖它的有效签注（无效签注不授予覆盖）。"""
        cover: dict[str, EndorsementCheck] = {}
        for end in self.endorsements:
            if not end.valid:
                continue
            for path in end.field_paths:
                cover.setdefault(path, end)
        return cover


def verify_envelope(raw_text: str, trust_store: dict[str, IssuerTrust]) -> tuple[LocatedNode | None, SecurityVerdict]:
    """验真整个信封。解析失败时返回 (None, 全未知裁决)，由管道记为格式错误。"""
    try:
        root = parse_located(raw_text)
    except LocatedParseError as exc:
        loc = exc.location.as_dict() if exc.location else None
        return None, SecurityVerdict(False, "malformed_envelope", (),
                                     parse_location=loc, parse_error=str(exc))
    except Exception:
        return None, SecurityVerdict(False, "malformed_envelope", ())

    iss = root.get("iss")
    aud = root.get("aud")
    provider = root.get("provider")
    record_id = root.get("record_id")
    payload = root.get("payload")
    endorsements = root.get("endorsements")
    if None in (iss, aud, provider, record_id, payload, endorsements):
        return root, SecurityVerdict(False, "missing_envelope_fields", ())

    trust = trust_store.get(iss.value)  # type: ignore[union-attr]
    checks: list[EndorsementCheck] = []
    overall = "none"

    if trust is None:
        overall = "unknown_issuer"
    elif trust.provider == "unknown":
        # 登记为 unknown 的合成发行方不服务任何真实 provider，按未知发行方处理
        overall = "unknown_issuer"
    elif aud.value != trust.expected_audience:  # type: ignore[union-attr]
        overall = "audience_mismatch"
    elif provider.value != trust.provider:  # type: ignore[union-attr]
        overall = "provider_mismatch"

    if endorsements.kind != "array":  # type: ignore[union-attr]
        return root, SecurityVerdict(False, overall or "bad_mac", tuple(checks))

    for end_node in endorsements.value:  # type: ignore[union-attr]
        scope_node = end_node.get("scope")
        paths_node = end_node.get("field_paths")
        mac_node = end_node.get("mac")
        if scope_node is None or paths_node is None or mac_node is None \
                or paths_node.kind != "array":
            checks.append(EndorsementCheck("?", frozenset(), False, "bad_mac"))
            continue
        scope = scope_node.value
        field_paths = [item.value for item in paths_node.value if item.kind == "string"]
        if trust is None or overall in ("audience_mismatch", "provider_mismatch"):
            checks.append(EndorsementCheck(scope, frozenset(field_paths), False,
                                           overall or "unknown_issuer"))
            continue
        try:
            snapshot = {p: _subtree(payload, p) for p in field_paths}  # type: ignore[arg-type]
        except KeyError:
            checks.append(EndorsementCheck(scope, frozenset(field_paths), False, "bad_mac"))
            continue
        base = {
            "iss": iss.value, "aud": aud.value, "provider": provider.value,  # type: ignore[union-attr]
            "record_id": record_id.value, "scope": scope,  # type: ignore[union-attr]
            "field_paths": sorted(field_paths), "snapshot": snapshot,
        }
        expected = hmac.new(trust.secret, canonical_json(base),  # type: ignore[union-attr]
                            hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(expected, mac_node.value)
        reason = "none" if ok else "bad_mac"
        if not ok and overall == "none":
            overall = "bad_mac"
        checks.append(EndorsementCheck(scope, frozenset(field_paths), ok, reason))

    trusted = overall == "none" and any(c.valid for c in checks)
    return root, SecurityVerdict(trusted, overall, tuple(checks))
