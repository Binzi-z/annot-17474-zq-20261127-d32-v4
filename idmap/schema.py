"""目标系统的固定 schema。

schema 在此冻结为代码常量；角色“固定枚举”的取值集合不写死在代码里，
而是运行期从独立参考对象 reference/role_enum.json 载入，保证枚举可独立演进与交叉核验。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class FieldType(str, Enum):
    STRING = "string"
    STRING_LIST = "string_list"
    ROLE_LIST = "role_list"
    OBJECT = "object"


class RecordVerdict(str, Enum):
    ACCEPTED = "ACCEPTED"
    PARTIALLY_ACCEPTED = "PARTIALLY_ACCEPTED"
    REJECTED = "REJECTED"


class FieldDecision(str, Enum):
    ACCEPTED = "ACCEPTED"                 # 有确定来源、类型与签注均通过
    ACCEPTED_EMPTY = "ACCEPTED_EMPTY"     # 合法空集合：来源显式给出空列表且在签注范围内
    PARTIALLY_ACCEPTED = "PARTIALLY_ACCEPTED"  # 多值字段部分元素被接受
    REJECTED = "REJECTED"                 # 字段被拒绝，原因见 reason
    UNKNOWN = "UNKNOWN"                   # 无法安全校验（验签失败/未知发行方/缺签注）


# 可复验原因码（审计输出机器可读）
class Reason(str, Enum):
    NONE = "none"
    MISSING_SOURCE = "missing_source"                 # 源层级缺字段
    EMPTY_MARKER = "empty_marker"                     # null / "" / "-" 等空标记
    TYPE_MISMATCH = "type_mismatch"                   # 同名不同类型
    MALFORMED_JSON = "malformed_json"                 # 格式错误
    DUPLICATE_CONFLICT = "duplicate_conflict"         # 重复键且取值冲突
    NOT_IN_ENUM = "not_in_fixed_enum"                 # 目标枚举中不存在 / missing 条目
    FORBIDDEN_MAPPING = "forbidden_mapping"           # 显式禁止的跨版本强转
    OUT_OF_ENDORSEMENT_SCOPE = "out_of_endorsement"  # 不在字段签注范围内
    SECURITY_UNKNOWN = "security_unknown"             # 验签失败/未知发行方/受众不符
    CROSS_CONTEXT = "cross_context_inheritance_blocked"  # 禁止跨上下文继承
    DUPLICATE_ELEMENT = "duplicate_element"           # 同值重复，去重保留
    COMBINED_SHARDS = "combined_within_same_scope"    # 同 scope 分片组合


@dataclass(frozen=True)
class TargetField:
    name: str
    type: FieldType
    required: bool
    description: str


# 固定目标 schema：字段集合冻结。roles 是唯一允许写入固定枚举标签的字段。
FROZEN_SCHEMA: tuple[TargetField, ...] = (
    TargetField("subject_id", FieldType.STRING, True, "主体唯一标识"),
    TargetField("display_name", FieldType.STRING, False, "展示名"),
    TargetField("email", FieldType.STRING, False, "邮箱"),
    TargetField("department", FieldType.STRING, False, "部门"),
    TargetField("roles", FieldType.ROLE_LIST, False, "固定枚举角色标签集合"),
    TargetField("entitlements", FieldType.STRING_LIST, False, "普通字符串权限（非枚举）"),
    TargetField("manager", FieldType.OBJECT, False, "嵌套上级信息"),
)

SCHEMA_FIELD_NAMES: frozenset[str] = frozenset(f.name for f in FROZEN_SCHEMA)
FIELD_BY_NAME: dict[str, TargetField] = {f.name: f for f in FROZEN_SCHEMA}

# 空标记集合：与“合法空集合”严格区分。空标记是标量层面的缺失信号，不是空列表。
EMPTY_MARKERS: frozenset[str] = frozenset({"", "-", "--", "null", "none", "n/a"})
