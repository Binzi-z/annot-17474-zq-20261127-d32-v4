"""位置感知 JSON 解析器（纯标准库手写递归下降）。

与 ``json.loads`` 的关键差异：
1. 每个节点携带 offset/line/column 与 JSON Pointer，支持原始位置 -> 归一字段的复验；
2. 对象的重复键全部保留在 ``entries`` 中，并在 ``duplicates`` 标注同值/冲突，
   绝不静默“后者覆盖前者”当成一个值；
3. 格式错误抛出带位置的 ``LocatedParseError``。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Location:
    offset: int
    line: int
    column: int

    def as_dict(self) -> dict[str, int]:
        return {"offset": self.offset, "line": self.line, "column": self.column}


class LocatedParseError(ValueError):
    def __init__(self, message: str, location: Location | None = None) -> None:
        self.location = location
        if location is not None:
            message = f"{message} (line {location.line}, column {location.column}, offset {location.offset})"
        super().__init__(message)


@dataclass
class DuplicateKey:
    key: str
    conflict: bool
    occurrences: list[dict[str, Any]]  # 每次出现的指针与位置、原始值


@dataclass
class LocatedNode:
    kind: str  # object | array | string | number | boolean | null
    value: Any
    location: Location
    end_location: Location
    pointer: str
    entries: list[tuple["LocatedNode", "LocatedNode"]] | None = None
    duplicates: list[DuplicateKey] = field(default_factory=list)

    # ---- 取值辅助 ------------------------------------------------------
    def raw(self) -> Any:
        """还原为普通 Python 值（对象重复键取最后一个，仅用于等价比较）。"""
        if self.kind == "object":
            return {k.raw(): v.raw() for k, v in self.entries or []}
        if self.kind == "array":
            return [item.raw() for item in self.value]
        return self.value

    def get(self, key: str) -> "LocatedNode | None":
        if self.kind != "object":
            return None
        # 标准 JSON 末值生效语义：返回最后一次出现；全部出现仍保留在 entries/duplicates 中
        found: LocatedNode | None = None
        for k, v in self.entries or []:
            if k.value == key:
                found = v
        return found

    def lookup(self, pointer: str) -> "LocatedNode | None":
        if pointer in ("", "/"):
            return self if pointer == "" else None
        tokens = [_unescape_token(t) for t in pointer.split("/")[1:]]
        node: LocatedNode | None = self
        for token in tokens:
            if node is None:
                return None
            if node.kind == "object":
                node = node.get(token)
            elif node.kind == "array":
                try:
                    node = node.value[int(token)]
                except (ValueError, IndexError):
                    return None
            else:
                return None
        return node

    def duplicate_conflict_keys(self) -> set[str]:
        return {d.key for d in self.duplicates if d.conflict}

    def duplicate_same_value_keys(self) -> set[str]:
        return {d.key for d in self.duplicates if not d.conflict}


def _escape_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _unescape_token(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


class _Tokenizer:
    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.i = 0
        self.line = 1
        self.col = 1

    def _loc(self) -> Location:
        return Location(self.i, self.line, self.col)

    def _advance(self, ch: str) -> None:
        self.i += 1
        if ch == "\n":
            self.line += 1
            self.col = 1
        else:
            self.col += 1

    def skip_ws(self) -> None:
        while self.i < self.n and self.text[self.i] in " \t\r\n":
            self._advance(self.text[self.i])

    def expect_literal(self, literal: str) -> Location:
        start = self._loc()
        for ch in literal:
            if self.i >= self.n or self.text[self.i] != ch:
                raise LocatedParseError(f"期望字面量 {literal!r}", self._loc())
            self._advance(ch)
        return start

    def next_token(self) -> tuple[str, Any, Location, Location]:
        self.skip_ws()
        if self.i >= self.n:
            raise LocatedParseError("意外的输入结束", self._loc())
        start = self._loc()
        ch = self.text[self.i]
        if ch == "{":
            self._advance(ch)
            return ("punct", "{", start, self._loc())
        if ch == "}":
            self._advance(ch)
            return ("punct", "}", start, self._loc())
        if ch == "[":
            self._advance(ch)
            return ("punct", "[", start, self._loc())
        if ch == "]":
            self._advance(ch)
            return ("punct", "]", start, self._loc())
        if ch == ":":
            self._advance(ch)
            return ("punct", ":", start, self._loc())
        if ch == ",":
            self._advance(ch)
            return ("punct", ",", start, self._loc())
        if ch == '"':
            value = self._read_string()
            return ("string", value, start, self._loc())
        if ch == "-" or ch.isdigit():
            return self._read_number(start)
        if self.text.startswith("true", self.i):
            self.expect_literal("true")
            return ("boolean", True, start, self._loc())
        if self.text.startswith("false", self.i):
            self.expect_literal("false")
            return ("boolean", False, start, self._loc())
        if self.text.startswith("null", self.i):
            self.expect_literal("null")
            return ("null", None, start, self._loc())
        raise LocatedParseError(f"非法字符 {ch!r}", start)

    def _read_string(self) -> str:
        self._advance('"')
        out: list[str] = []
        while True:
            if self.i >= self.n:
                raise LocatedParseError("字符串未闭合", self._loc())
            ch = self.text[self.i]
            if ch == '"':
                self._advance(ch)
                return "".join(out)
            if ch == "\\":
                self._advance(ch)
                if self.i >= self.n:
                    raise LocatedParseError("转义未闭合", self._loc())
                esc = self.text[self.i]
                self._advance(esc)
                simple = {'"': '"', "\\": "\\", "/": "/", "b": "\b",
                          "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
                if esc in simple:
                    out.append(simple[esc])
                elif esc == "u":
                    hex4 = self.text[self.i:self.i + 4]
                    if len(hex4) != 4 or any(c not in "0123456789abcdefABCDEF" for c in hex4):
                        raise LocatedParseError("非法 \\u 转义", self._loc())
                    code = int(hex4, 16)
                    for _ in range(4):
                        self._advance(self.text[self.i])
                    # 代理对
                    if 0xD800 <= code <= 0xDBFF and self.text.startswith("\\u", self.i):
                        saved = self.i
                        self._advance("\\")
                        self._advance("u")
                        hex4b = self.text[self.i:self.i + 4]
                        if len(hex4b) == 4 and all(c in "0123456789abcdefABCDEF" for c in hex4b):
                            low = int(hex4b, 16)
                            if 0xDC00 <= low <= 0xDFFF:
                                for _ in range(4):
                                    self._advance(self.text[self.i])
                                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                                out.append(chr(code))
                                continue
                        self.i = saved
                        self.line, self.col = self._recompute_line_col(saved)
                    out.append(chr(code))
                else:
                    raise LocatedParseError(f"非法转义 \\{esc}", self._loc())
            else:
                if ord(ch) < 0x20:
                    raise LocatedParseError("字符串中出现控制字符", self._loc())
                out.append(ch)
                self._advance(ch)

    def _recompute_line_col(self, offset: int) -> tuple[int, int]:
        line = self.text.count("\n", 0, offset) + 1
        last_nl = self.text.rfind("\n", 0, offset)
        return line, offset - last_nl

    def _read_number(self, start: Location) -> tuple[str, Any, Location, Location]:
        begin = self.i
        if self.text[self.i] == "-":
            self._advance("-")
        if self.i >= self.n or not self.text[self.i].isdigit():
            raise LocatedParseError("非法数字", self._loc())
        if self.text[self.i] == "0":
            self._advance("0")
        else:
            while self.i < self.n and self.text[self.i].isdigit():
                self._advance(self.text[self.i])
        is_float = False
        if self.i < self.n and self.text[self.i] == ".":
            is_float = True
            self._advance(".")
            if self.i >= self.n or not self.text[self.i].isdigit():
                raise LocatedParseError("非法小数部分", self._loc())
            while self.i < self.n and self.text[self.i].isdigit():
                self._advance(self.text[self.i])
        if self.i < self.n and self.text[self.i] in "eE":
            is_float = True
            self._advance(self.text[self.i])
            if self.i < self.n and self.text[self.i] in "+-":
                self._advance(self.text[self.i])
            if self.i >= self.n or not self.text[self.i].isdigit():
                raise LocatedParseError("非法指数部分", self._loc())
            while self.i < self.n and self.text[self.i].isdigit():
                self._advance(self.text[self.i])
        token_text = self.text[begin:self.i]
        value: Any = float(token_text) if is_float else int(token_text)
        return ("number", value, start, self._loc())


class _Parser:
    def __init__(self, text: str) -> None:
        self.tok = _Tokenizer(text)

    def parse(self) -> LocatedNode:
        node = self._parse_value("")
        self.tok.skip_ws()
        if self.tok.i != self.tok.n:
            raise LocatedParseError("根值之后仍有多余字符", self.tok._loc())
        return node

    def _parse_value(self, pointer: str) -> LocatedNode:
        kind, value, start, end = self.tok.next_token()
        if kind == "punct" and value == "{":
            return self._parse_object(pointer, start)
        if kind == "punct" and value == "[":
            return self._parse_array(pointer, start)
        if kind in ("string", "number", "boolean", "null"):
            return LocatedNode(kind=kind, value=value, location=start, end_location=end, pointer=pointer)
        raise LocatedParseError("期望一个 JSON 值", start)

    def _parse_object(self, pointer: str, start: Location) -> LocatedNode:
        entries: list[tuple[LocatedNode, LocatedNode]] = []
        first_seen: dict[str, tuple[LocatedNode, LocatedNode]] = {}
        occurrences: dict[str, list[dict[str, Any]]] = {}
        self.tok.skip_ws()
        if self._peek_punct("}"):
            return LocatedNode("object", {}, start, self.tok._loc(), pointer, entries=entries)
        while True:
            self.tok.skip_ws()
            key_kind, key_value, key_start, key_end = self.tok.next_token()
            if key_kind != "string":
                raise LocatedParseError("对象键必须是字符串", key_start)
            self.tok.skip_ws()
            if not self._consume_punct(":"):
                raise LocatedParseError("对象键后缺少 ':'", self.tok._loc())
            child_pointer = f"{pointer}/{_escape_token(key_value)}"
            value_node = self._parse_value(child_pointer)
            key_node = LocatedNode("string", key_value, key_start, key_end, child_pointer)
            entries.append((key_node, value_node))
            occ = {"pointer": child_pointer, "location": key_start.as_dict(),
                   "value_pointer": value_node.pointer, "raw": value_node.raw()}
            occurrences.setdefault(key_value, []).append(occ)
            if key_value not in first_seen:
                first_seen[key_value] = (key_node, value_node)
            if not self._consume_punct(","):
                if not self._consume_punct("}"):
                    raise LocatedParseError("对象缺少 '}' 或 ','", self.tok._loc())
                break
        duplicates = self._build_duplicates(occurrences)
        ordered = {k.value: v for k, v in entries}
        end = self.tok._loc()
        node = LocatedNode("object", ordered, start, end, pointer, entries=entries, duplicates=duplicates)
        return node

    def _build_duplicates(self, occurrences: dict[str, list[dict[str, Any]]]) -> list[DuplicateKey]:
        result: list[DuplicateKey] = []
        for key, occs in occurrences.items():
            if len(occs) < 2:
                continue
            first_raw = occs[0]["raw"]
            conflict = any(_raw_not_equal(o["raw"], first_raw) for o in occs[1:])
            result.append(DuplicateKey(key=key, conflict=conflict, occurrences=occs))
        return result

    def _parse_array(self, pointer: str, start: Location) -> LocatedNode:
        items: list[LocatedNode] = []
        self.tok.skip_ws()
        if self._peek_punct("]"):
            return LocatedNode("array", items, start, self.tok._loc(), pointer)
        idx = 0
        while True:
            items.append(self._parse_value(f"{pointer}/{idx}"))
            idx += 1
            if not self._consume_punct(","):
                if not self._consume_punct("]"):
                    raise LocatedParseError("数组缺少 ']' 或 ','", self.tok._loc())
                break
        return LocatedNode("array", items, start, self.tok._loc(), pointer)

    def _peek_punct(self, punct: str) -> bool:
        self.tok.skip_ws()
        if self.tok.i < self.tok.n and self.tok.text[self.tok.i] == punct:
            self.tok._advance(punct)
            return True
        return False

    def _consume_punct(self, punct: str) -> bool:
        return self._peek_punct(punct)


def _raw_not_equal(a: Any, b: Any) -> bool:
    """语义不等价比较；类型不同即视为冲突（同名不同类型不能当成一个值）。"""
    if type(a) is not type(b):
        return True
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return True
        return any(_raw_not_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return True
        return any(_raw_not_equal(x, y) for x, y in zip(a, b))
    return a != b


def parse_located(text: str) -> LocatedNode:
    """解析 JSON 文本，返回带完整位置与重复键信息的节点树。"""
    if not isinstance(text, str):
        raise TypeError("parse_located 仅接受 str")
    return _Parser(text).parse()
