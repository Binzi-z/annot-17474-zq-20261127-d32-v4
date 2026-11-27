# 身份属性映射的类型完整性校验

两个模拟身份提供方（alpha v1 扁平格式、beta v2 嵌套格式）到固定目标 schema 的**离线**属性转换参考实现。
仅使用 Windows Python 3.12 标准库（`json/hmac/hashlib/dataclasses/enum/pathlib/random/base64/unittest`），无第三方依赖。

## 设计要点如何对应题面

| 题面要求 | 实现位置 |
| --- | --- |
| 角色标签只在固定枚举且有对应来源时可写入 | `reference/role_enum.json` 独立枚举（`admin` 由 `is_management` 独立标记）；`idmap/adapters.py::map_role_token` 只接受 `direct/cross_version` |
| 所有缺失与跨版本映射显式声明 | `reference/role_mappings.json`：每个源 token 必须是 `direct/cross_version/forbidden/missing` 之一；未登记者运行期判 `undeclared` 拒绝 |
| 空列表/重复键/空标记/格式错误/同名不同类型不默认成一个值 | `idmap/located_json.py` 手写位置解析器：重复键全部保留并区分同值/冲突；`EMPTY_MARKERS` 与合法空列表分治；畸形带 offset/line/column |
| 派生字段可追确定来源、禁止跨上下文继承 | 每条 provenance 含信封绝对指针、payload 相对指针、原始位置、映射 token、签注 scope；分片 scope 与签注 scope 不一致整片拒绝（`CROSS_CONTEXT`） |
| 接受/部分接受/拒绝可复验 | 记录级 `ACCEPTED/PARTIALLY_ACCEPTED/REJECTED` + 字段级 `FieldDecision` + 机器可读原因码（`idmap/schema.py::Reason`） |
| 发行方/受众/字段签注 HMAC 验真 | `idmap/security.py`，HMAC-SHA256 规范化签名，`hmac.compare_digest` 比对；合成密钥在 `reference/issuers.json` |
| 同 scope 分片组合 | `adapters.py::adapt_roles` 按签注 scope 分桶，桶内去重组合，跨 scope 不合并 |
| 合法空集合 vs 安全未知分列 | 审计记录中 `accepted_empty` 与 `security_unknown` 是两个独立列表，绝不混写 |
| 嵌套数据原始位置→归一字段 | provenance 同时给 `source_pointer`（/payload/...）与 `payload_pointer`（/identity/...）及位置三元组 |
| 穷举交叉检查 + 旧来源强转 admin 反例 | `tools/crosscheck.py`：token×枚举全矩阵（95 格），严格口径零升级；朴素口径 `NAIVE_COMPAT` 故意产出 `legacy_admin/legacy_owner → admin` 反例并被定位 |
| 6 万合成声明、单映射替换触达统计、旧口径独立重放 | `tools/run_experiment.py`、`tools/replay_check.py` |

## 目录

```
reference/            独立参考小对象（枚举/映射/发行方信任材料），代码不内嵌角色取值
idmap/                参考实现：schema、位置解析器、参考加载、HMAC、适配器、管道
tools/                语料生成、穷举交叉检查、端到端实验、独立重放
tests/                26 条 unittest（含原有 fixture 测试）
artifacts/            实验产物（已 gitignore）
```

## 复验步骤

```powershell
# 1) 规则测试
python -m unittest discover -s tests -v

# 2) 生成 60000 条合成声明并跑完整实验（约 90 秒）
python -m tools.run_experiment 60000

# 3) 全新解释器进程独立重放钉版 r0，逐记录比对
python -m tools.replay_check
```

## 最近一次实验证据（artifacts/）

- 60000 条：13 类异常各约 1500 条 + 41824 条干净记录；
  裁决 `ACCEPTED 16730 / PARTIALLY_ACCEPTED 37197 / REJECTED 6073`
  （6073 = 4547 安全未知 + 1526 格式错误，两类分列）。
- 首次格式错误定位：ordinal 5，`字符串未闭合 (line 1, column 288, offset 287)`。
- 穷举矩阵 95 格：`strict_policy_safe=true`；朴素口径反例恰好为
  `alpha/legacy_admin → admin`、`beta/legacy_owner → admin`，严格管道下均被 `forbidden_mapping` 拒绝。
- 单映射替换（仅 `alpha/viewer: direct → forbidden`）：
  实际重复解释次数 r0=r1=**5151**（解释次数不变，处置全量翻转：接受 5151 → 拒绝 5151）；
  实际触达 provider 仅 `["alpha"]`、记录 **4772** 条；首次偏离 ordinal 1（`ALPHA-000001`）。
- 独立重放：`r0_pinned_hash == r0_replay_hash`，60000 条逐记录零分歧。

## 安全口径

`NAIVE_COMPAT` 策略仅用于穷举检查证明“旧来源强转新管理角色”的反例可被捕获，
生产管道 `pipeline.process_claim` 默认且只应使用 `AdapterPolicy.STRICT`。
`reference/issuers.json` 中为本地合成密钥，非真实凭据。
