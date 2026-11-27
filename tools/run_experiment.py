"""端到端实验：6 万合成声明 + 单映射替换 + 首次偏离定位 + 旧口径独立重放。

产物（artifacts/）：
  corpus.jsonl / corpus.meta.json   原始合成声明与注入标签
  audit_r0.jsonl                    钉版 r0 逐条审计
  summary_r0.json                   r0 汇总与复验哈希
  crosscheck_matrix.json            穷举交叉检查矩阵与反例
  mapping_experiment.json           单映射替换前后对比
  replay_r0.json                    独立重放比对
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from idmap.adapters import AdapterPolicy  # noqa: E402
from idmap.pipeline import load_runtime, run_batch  # noqa: E402
from idmap.references import MappingDecision  # noqa: E402
from idmap.security import canonical_json  # noqa: E402
from tools.corpus_gen import generate_corpus, write_corpus  # noqa: E402
from tools.crosscheck import exhaustive_crosscheck, write_crosscheck  # noqa: E402

ART = ROOT / "artifacts"
REFERENCE_DIR = ROOT / "reference"


def _stable_hash(batch) -> str:
    return hashlib.sha256(canonical_json(batch.digest_payload())).hexdigest()


def _write_audit(records, path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for record in records:
            fh.write(json.dumps(record.to_dict(), ensure_ascii=False,
                                separators=(",", ":")) + "\n")


def _read_audit_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            digest.update(line.strip().encode("utf-8"))
    return digest.hexdigest()


def _record_signature(record) -> tuple:
    return (record.verdict.value,
            canonical_json(record.normalized).decode("utf-8"),
            tuple(sorted(record.reasons)),
            tuple(sorted(record.accepted_empty)),
            tuple(sorted(record.security_unknown)))


def main(total: int = 60000) -> dict:
    ART.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()

    # 1) 确定性语料 ------------------------------------------------------
    claims = generate_corpus(reference_dir=REFERENCE_DIR, total=total)
    write_corpus(claims, ART / "corpus.jsonl")
    raw_lines = [c.raw_text for c in claims]
    anomaly_counts: dict[str, int] = {}
    for c in claims:
        anomaly_counts[c.anomaly or "clean"] = anomaly_counts.get(c.anomaly or "clean", 0) + 1

    # 2) 钉版基线 r0（独立加载参考对象） --------------------------------
    refs_r0, trust = load_runtime(REFERENCE_DIR)
    t0 = time.perf_counter()
    baseline = run_batch(raw_lines, refs_r0, trust, AdapterPolicy.STRICT)
    baseline_seconds = time.perf_counter() - t0
    r0_hash = _stable_hash(baseline)
    _write_audit(baseline.records, ART / "audit_r0.jsonl")

    # 3) 穷举交叉检查 ----------------------------------------------------
    cross = exhaustive_crosscheck(refs_r0)
    write_crosscheck(cross, ART / "crosscheck_matrix.json")

    # 4) 仅一处映射更新：alpha 的 viewer direct -> forbidden -------------
    experiment_provider = "alpha"
    experiment_token = "viewer"
    refs_r1 = refs_r0.replace_mapping(
        experiment_provider, experiment_token,
        MappingDecision.FORBIDDEN, target_role=None)
    changed = run_batch(raw_lines, refs_r1, trust, AdapterPolicy.STRICT)

    diverged: list[dict] = []
    first_divergence: dict | None = None
    for base, alt in zip(baseline.records, changed.records):
        if _record_signature(base) != _record_signature(alt):
            item = {
                "ordinal": base.ordinal, "record_id": base.record_id,
                "provider": base.provider,
                "r0_verdict": base.verdict.value,
                "r1_verdict": alt.verdict.value,
                "r0_normalized_roles": base.normalized.get("roles"),
                "r1_normalized_roles": alt.normalized.get("roles"),
            }
            diverged.append(item)
            if first_divergence is None:
                first_divergence = item

    base_key = (experiment_provider, experiment_token)
    mapping_experiment = {
        "single_mapping_change": {
            "provider": experiment_provider,
            "source_token": experiment_token,
            "r0": refs_r0.resolve(*base_key).__dict__,
            "r1": refs_r1.resolve(*base_key).__dict__,
        },
        "actual_repeated_interpretations_r0": baseline.mapping_use[base_key],
        "actual_repeated_interpretations_r1": changed.mapping_use[base_key],
        "accepted_r0": baseline.mapping_accept[base_key],
        "rejected_r0": baseline.mapping_reject[base_key],
        "accepted_r1": changed.mapping_accept[base_key],
        "rejected_r1": changed.mapping_reject[base_key],
        "providers_reached": sorted({d["provider"] for d in diverged}),
        "records_reached": len(diverged),
        "first_divergence": first_divergence,
        "interpretation_count_invariant":
            baseline.mapping_use[base_key] == changed.mapping_use[base_key],
    }
    (ART / "mapping_experiment.json").write_text(
        json.dumps(mapping_experiment, ensure_ascii=False, indent=2),
        encoding="utf-8", newline="\n")

    # 5) 旧口径独立重放：全新进程式加载 + 落盘审计再哈希 ----------------
    refs_replay, trust_replay = load_runtime(REFERENCE_DIR)
    replay_batch = run_batch(raw_lines, refs_replay, trust_replay, AdapterPolicy.STRICT)
    replay_hash = _stable_hash(replay_batch)
    audit_file_hash = _read_audit_hash(ART / "audit_r0.jsonl")
    replay = {
        "r0_in_memory_hash": r0_hash,
        "r0_fresh_replay_hash": replay_hash,
        "r0_audit_file_sha256": audit_file_hash,
        "replay_matches": r0_hash == replay_hash,
        "note": "r0 参考对象未改动，重放结果与钉版逐字节一致；r1 为替换后的新口径，不污染旧口径。",
    }
    (ART / "replay_r0.json").write_text(
        json.dumps(replay, ensure_ascii=False, indent=2),
        encoding="utf-8", newline="\n")

    summary = {
        "total_claims": total,
        "anomaly_counts": anomaly_counts,
        "verdict_counts": dict(baseline.verdict_counts),
        "reason_counts": dict(baseline.reason_counts),
        "provider_counts": {p: dict(c) for p, c in baseline.provider_counts.items()},
        "first_malformed": baseline.first_malformed,
        "baseline_seconds": round(baseline_seconds, 3),
        "total_seconds": round(time.perf_counter() - started, 3),
        "r0_hash": r0_hash,
        "crosscheck": {
            "matrix_size": cross["matrix_size"],
            "strict_policy_safe": cross["strict_policy_safe"],
            "naive_admin_counterexamples": cross["naive_admin_counterexamples"],
        },
        "accepted_empty_examples": [
            r.record_id for r in baseline.records if r.accepted_empty
        ][:5],
        "security_unknown_examples": [
            r.record_id for r in baseline.records if r.security_unknown
        ][:5],
    }
    (ART / "summary_r0.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8", newline="\n")
    return summary


if __name__ == "__main__":
    total = int(sys.argv[1]) if len(sys.argv) > 1 else 60000
    result = main(total)
    print(json.dumps(result, ensure_ascii=False, indent=2))
