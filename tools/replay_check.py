"""旧口径独立重放校验（可在全新解释器进程中运行）。

从磁盘读取 corpus.jsonl，重新加载钉版 r0 参考对象后整条管道重放，
与 artifacts/audit_r0.jsonl 的落盘哈希和 r0 内存哈希逐一比对。
用法： python -m tools.replay_check
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from idmap.adapters import AdapterPolicy  # noqa: E402
from idmap.pipeline import load_runtime, run_batch  # noqa: E402
from idmap.security import canonical_json  # noqa: E402

ART = ROOT / "artifacts"


def main() -> int:
    raw_lines = (ART / "corpus.jsonl").read_text(encoding="utf-8").splitlines()
    refs, trust = load_runtime(ROOT / "reference")
    replay = run_batch(raw_lines, refs, trust, AdapterPolicy.STRICT)
    replay_hash = hashlib.sha256(canonical_json(replay.digest_payload())).hexdigest()

    summary = json.loads((ART / "summary_r0.json").read_text(encoding="utf-8"))
    prior_hash = summary["r0_hash"]

    audit_file_hash = hashlib.sha256()
    audit_lines = 0
    with (ART / "audit_r0.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            audit_file_hash.update(line.strip().encode("utf-8"))
            audit_lines += 1

    # 逐记录与落盘审计比对（独立反序列化，确保不依赖内存对象）
    mismatches: list[int] = []
    with (ART / "audit_r0.jsonl").open("r", encoding="utf-8") as fh:
        for ordinal, (line, record) in enumerate(zip(fh, replay.records), start=1):
            if json.loads(line) != record.to_dict():
                mismatches.append(ordinal)

    report = {
        "process": "fresh_interpreter_replay",
        "claims_replayed": len(raw_lines),
        "audit_lines_compared": audit_lines,
        "r0_pinned_hash": prior_hash,
        "r0_replay_hash": replay_hash,
        "r0_audit_file_sha256": audit_file_hash.hexdigest(),
        "record_level_mismatches": mismatches[:10],
        "replay_matches_pinned": replay_hash == prior_hash and not mismatches,
    }
    (ART / "replay_independent.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8", newline="\n")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["replay_matches_pinned"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
