"""穷举参考交叉检查。

对每个 provider，枚举“参考对象登记的全部源 token × 目标固定枚举的全部角色”，
分别用严格口径与朴素兼容口径解释，断言：
1. 两份格式都能解析、参考对象完整覆盖每个 token（无隐式缺省）；
2. 严格口径永远不会把 forbidden/missing/undeclared 的旧来源写进任何角色，
   尤其不会写进管理角色 admin；
3. 朴素口径确实会产生“旧来源 -> 新管理角色 admin”的反例，且这些反例被本检查枚举定位。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from idmap.adapters import AdapterPolicy, AlphaAdapter, BetaAdapter
from idmap.references import MappingDecision, ReferenceStore


@dataclass(frozen=True)
class MatrixCell:
    provider: str
    source_token: str
    target_role: str
    strict_emits: bool
    naive_emits: bool
    source_decision: str
    is_management_target: bool

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "source_token": self.source_token,
            "target_role": self.target_role,
            "source_decision": self.source_decision,
            "is_management_target": self.is_management_target,
            "strict_emits": self.strict_emits,
            "naive_emits": self.naive_emits,
        }


def _all_tokens(references: ReferenceStore, provider: str) -> list[str]:
    return sorted(references.mappings[provider].keys())


def exhaustive_crosscheck(references: ReferenceStore) -> dict:
    adapters = {
        "alpha": AlphaAdapter(references, AdapterPolicy.STRICT),
        "beta": BetaAdapter(references, AdapterPolicy.STRICT),
    }
    naive = {
        "alpha": AlphaAdapter(references, AdapterPolicy.NAIVE_COMPAT),
        "beta": BetaAdapter(references, AdapterPolicy.NAIVE_COMPAT),
    }
    matrix: list[MatrixCell] = []
    counterexamples: list[dict] = []
    parse_blockers: list[dict] = []

    for provider in ("alpha", "beta"):
        for token in _all_tokens(references, provider):
            entry = references.resolve(provider, token)
            strict_decision, _, strict_entry = adapters[provider].map_role_token(token)
            _, _, naive_entry = naive[provider].map_role_token(token)
            strict_target = strict_entry.target_role if strict_decision.value == "ACCEPTED" else None
            naive_target = naive_entry.target_role
            for role in sorted(references.role_names()):
                strict_emits = strict_target == role
                naive_emits = naive_target == role
                cell = MatrixCell(
                    provider=provider, source_token=token, target_role=role,
                    strict_emits=strict_emits, naive_emits=naive_emits,
                    source_decision=entry.decision.value,
                    is_management_target=references.is_management(role),
                )
                matrix.append(cell)
                # 反例：严格口径拒绝，但朴素口径把旧来源强转成管理角色
                if (not strict_emits and naive_emits and cell.is_management_target
                        and entry.decision in (MappingDecision.FORBIDDEN,
                                               MappingDecision.MISSING,
                                               MappingDecision.UNDECLARED)):
                    counterexamples.append(cell.to_dict())
            # 严格口径对 forbidden 的 token 必须无任何目标角色输出
            if entry.decision == MappingDecision.FORBIDDEN and strict_target is not None:
                parse_blockers.append({
                    "provider": provider, "token": token,
                    "problem": "严格口径错误地接受了 forbidden 映射",
                })

    strict_admin_escalations = [
        c.to_dict() for c in matrix
        if c.strict_emits and c.is_management_target
        and c.source_decision in (MappingDecision.FORBIDDEN.value,
                                  MappingDecision.MISSING.value,
                                  MappingDecision.UNDECLARED.value)
    ]
    return {
        "matrix_size": len(matrix),
        "cells": [c.to_dict() for c in matrix],
        "strict_admin_escalations": strict_admin_escalations,
        "naive_admin_counterexamples": counterexamples,
        "parse_blockers": parse_blockers,
        "strict_policy_safe": not strict_admin_escalations and not parse_blockers,
        "naive_policy_demonstrates_escalation": len(counterexamples) > 0,
    }


def write_crosscheck(result: dict, out_path: str | Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
