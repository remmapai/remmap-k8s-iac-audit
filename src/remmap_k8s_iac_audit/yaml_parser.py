"""Zero-dependency multi-document YAML & JSON parser with 1-based line tracking."""

from __future__ import annotations

import json
import re
from typing import Any

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 64


class ParseError(ValueError):
    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.line = line


class LineDict(dict):
    """dict subclass that preserves 1-based line numbers for the mapping and its keys."""

    def __init__(self, *args: Any, line: int = 1, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.line: int = line
        self.key_lines: dict[str, int] = {}

    def set_with_line(self, key: Any, value: Any, line: int) -> None:
        self[key] = value
        self.key_lines[str(key)] = line

    def key_line(self, key: str, default: int | None = None) -> int:
        if key in self.key_lines:
            return self.key_lines[key]
        return default if default is not None else self.line


class LineList(list):
    """list subclass that preserves 1-based line numbers for the sequence and each item."""

    def __init__(self, *args: Any, line: int = 1) -> None:
        super().__init__(*args)
        self.line: int = line
        self.item_lines: list[int] = []

    def append_with_line(self, value: Any, line: int) -> None:
        self.append(value)
        self.item_lines.append(line)

    def item_line(self, idx: int, default: int | None = None) -> int:
        if 0 <= idx < len(self.item_lines):
            return self.item_lines[idx]
        return default if default is not None else self.line


_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")


def _strip_comment(text: str) -> str:
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _parse_scalar(raw: str, line: int) -> Any:
    s = raw.strip()
    if s == "" or s in ("null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            return json.loads(s)
        except json.JSONDecodeError as exc:
            raise ParseError(f"Invalid double-quoted string: {exc.msg}", line) from exc
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if _INT_RE.match(s):
        return int(s)
    if _FLOAT_RE.match(s):
        return float(s)
    return s


def _split_key_value(text: str, line: int) -> tuple[str, str] | None:
    """Split a YAML mapping line 'key: value' respecting quotes and flow collections."""
    in_single = False
    in_double = False
    depth = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0:
                if i + 1 == n or text[i + 1] in (" ", "\t"):
                    key_raw = text[:i].strip()
                    val_raw = text[i + 1 :].strip()
                    if not key_raw:
                        return None
                    key_val = _parse_scalar(key_raw, line)
                    return str(key_val), val_raw
        i += 1
    return None


class _FlowParser:
    """Recursive-descent parser for YAML flow collections ({...}, [...]) and JSON."""

    def __init__(self, text: str, base_line: int) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.line = base_line

    def _skip_ws(self) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "\n":
                self.line += 1
                self.pos += 1
            elif ch in (" ", "\t", "\r"):
                self.pos += 1
            elif ch == "#":
                while self.pos < self.n and self.text[self.pos] != "\n":
                    self.pos += 1
            else:
                break

    def parse(self, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            raise ParseError("Maximum nesting depth exceeded", self.line)
        self._skip_ws()
        if self.pos >= self.n:
            raise ParseError("Unexpected end of flow value", self.line)
        ch = self.text[self.pos]
        if ch == "{":
            return self._parse_dict(depth + 1)
        if ch == "[":
            return self._parse_list(depth + 1)
        if ch == '"':
            return self._parse_double_string()
        if ch == "'":
            return self._parse_single_string()
        return self._parse_plain_scalar()

    def _parse_double_string(self) -> str:
        start_line = self.line
        start = self.pos
        self.pos += 1
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "\\":
                self.pos += 2
                continue
            if ch == '"':
                self.pos += 1
                raw = self.text[start : self.pos]
                try:
                    return json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise ParseError(f"Invalid string literal: {exc.msg}", start_line) from exc
            if ch == "\n":
                self.line += 1
            self.pos += 1
        raise ParseError("Unterminated double-quoted string", start_line)

    def _parse_single_string(self) -> str:
        start_line = self.line
        self.pos += 1
        chars: list[str] = []
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "'":
                if self.pos + 1 < self.n and self.text[self.pos + 1] == "'":
                    chars.append("'")
                    self.pos += 2
                    continue
                self.pos += 1
                return "".join(chars)
            if ch == "\n":
                self.line += 1
            chars.append(ch)
            self.pos += 1
        raise ParseError("Unterminated single-quoted string", start_line)

    def _parse_plain_scalar(self) -> Any:
        start_line = self.line
        start = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (",", "]", "}", "\n"):
                break
            if ch == ":" and (self.pos + 1 >= self.n or self.text[self.pos + 1] in (" ", "\t", "\n", ",", "]", "}")):
                break
            self.pos += 1
        raw = self.text[start : self.pos].strip()
        return _parse_scalar(raw, start_line)

    def _parse_dict(self, depth: int) -> LineDict:
        start_line = self.line
        d = LineDict(line=start_line)
        self.pos += 1  # skip '{'
        self._skip_ws()
        if self.pos < self.n and self.text[self.pos] == "}":
            self.pos += 1
            return d
        while self.pos < self.n:
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1
                return d
            key_line = self.line
            key = self.parse(depth + 1)
            self._skip_ws()
            if self.pos >= self.n or self.text[self.pos] != ":":
                raise ParseError("Expected ':' in flow mapping", self.line)
            self.pos += 1
            val = self.parse(depth + 1)
            d.set_with_line(str(key), val, key_line)
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.text[self.pos] == "}":
                self.pos += 1
                return d
            raise ParseError("Expected ',' or '}' in flow mapping", self.line)
        raise ParseError("Unterminated flow mapping '{'", start_line)

    def _parse_list(self, depth: int) -> LineList:
        start_line = self.line
        lst = LineList(line=start_line)
        self.pos += 1  # skip '['
        self._skip_ws()
        if self.pos < self.n and self.text[self.pos] == "]":
            self.pos += 1
            return lst
        while self.pos < self.n:
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1
                return lst
            item_line = self.line
            val = self.parse(depth + 1)
            lst.append_with_line(val, item_line)
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < self.n and self.text[self.pos] == "]":
                self.pos += 1
                return lst
            raise ParseError("Expected ',' or ']' in flow sequence", self.line)
        raise ParseError("Unterminated flow sequence '['", start_line)


def parse_json_with_lines(text: str) -> Any:
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ParseError("File exceeds maximum allowed size", 1)
    # Validate strict JSON first with stdlib json
    try:
        json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSON: {exc.msg}", exc.lineno) from exc
    parser = _FlowParser(text, 1)
    return parser.parse()


def _is_balanced_flow(text: str) -> bool:
    in_single = False
    in_double = False
    braces = 0
    brackets = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "{":
                braces += 1
            elif ch == "}":
                braces -= 1
            elif ch == "[":
                brackets += 1
            elif ch == "]":
                brackets -= 1
        i += 1
    return not in_single and not in_double and braces == 0 and brackets == 0


class _YamlDocParser:
    def __init__(self, lines: list[tuple[int, str]]) -> None:
        self.lines = lines
        self.n = len(lines)
        self.idx = 0

    def _skip_empty(self) -> None:
        while self.idx < self.n:
            _, raw = self.lines[self.idx]
            stripped = _strip_comment(raw).strip()
            if stripped == "":
                self.idx += 1
            else:
                break

    def _peek(self) -> tuple[int, int, str] | None:
        self._skip_empty()
        if self.idx >= self.n:
            return None
        lineno, raw = self.lines[self.idx]
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise ParseError("Tabs are not allowed in YAML indentation", lineno)
        indent = len(raw) - len(raw.lstrip(" "))
        content = _strip_comment(raw[indent:])
        return lineno, indent, content

    def parse(self) -> Any:
        peek = self._peek()
        if peek is None:
            return None
        lineno, indent, content = peek
        if content.startswith("{") or content.startswith("["):
            return self._consume_flow(content, lineno)
        return self._parse_block(indent, 0)

    def _consume_flow(self, first_fragment: str, start_line: int) -> Any:
        buf = [first_fragment]
        self.idx += 1
        while not _is_balanced_flow("\n".join(buf)):
            if self.idx >= self.n:
                raise ParseError("Unterminated flow collection", start_line)
            _, raw = self.lines[self.idx]
            buf.append(_strip_comment(raw))
            self.idx += 1
        parser = _FlowParser("\n".join(buf), start_line)
        val = parser.parse()
        parser._skip_ws()
        if parser.pos < parser.n:
            raise ParseError("Trailing characters after flow collection", parser.line)
        return val

    def _consume_block_scalar(self, style: str, parent_indent: int) -> str:
        self.idx += 1
        collected: list[str] = []
        block_indent: int | None = None
        while self.idx < self.n:
            _, raw = self.lines[self.idx]
            if raw.strip() == "":
                collected.append("")
                self.idx += 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if ind <= parent_indent:
                break
            if block_indent is None:
                block_indent = ind
            collected.append(raw[min(ind, block_indent) :])
            self.idx += 1
        # Trim trailing blank lines unless '+' chomping
        if not style.endswith("+"):
            while collected and collected[-1] == "":
                collected.pop()
        if style.startswith(">"):
            out = " ".join(part if part != "" else "\n" for part in collected)
        else:
            out = "\n".join(collected)
        if style.endswith("-"):
            return out
        return out + ("\n" if out else "")

    def _parse_block(self, min_indent: int, depth: int) -> Any:
        if depth > MAX_DEPTH:
            peek = self._peek()
            raise ParseError("Maximum YAML nesting depth exceeded", peek[0] if peek else 1)
        peek = self._peek()
        if peek is None:
            return None
        lineno, indent, content = peek
        if indent < min_indent:
            return None
        if content == "-" or content.startswith("- "):
            return self._parse_sequence(indent, depth + 1)
        if _split_key_value(content, lineno) is not None:
            return self._parse_mapping(indent, depth + 1)
        if content.startswith("{") or content.startswith("["):
            return self._consume_flow(content, lineno)
        self.idx += 1
        return _parse_scalar(content, lineno)

    def _parse_sequence(self, seq_indent: int, depth: int) -> LineList:
        peek = self._peek()
        lst = LineList(line=peek[0] if peek else 1)
        while True:
            peek = self._peek()
            if peek is None:
                break
            lineno, indent, content = peek
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise ParseError("Unexpected indentation in sequence", lineno)
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].lstrip(" ")
            item_indent = indent + 2
            if rest == "":
                self.idx += 1
                nxt = self._peek()
                if nxt is None or nxt[1] <= seq_indent:
                    lst.append_with_line(None, lineno)
                else:
                    lst.append_with_line(self._parse_block(nxt[1], depth + 1), lineno)
            elif rest in ("|", "|-", "|+", ">", ">-", ">+"):
                val = self._consume_block_scalar(rest, seq_indent)
                lst.append_with_line(val, lineno)
            elif rest.startswith("{") or rest.startswith("["):
                val = self._consume_flow(rest, lineno)
                lst.append_with_line(val, lineno)
            elif rest == "-" or rest.startswith("- "):
                # Nested inline sequence
                self.lines[self.idx] = (lineno, " " * item_indent + rest)
                val = self._parse_sequence(item_indent, depth + 1)
                lst.append_with_line(val, lineno)
            else:
                kv = _split_key_value(rest, lineno)
                if kv is not None:
                    # Inline mapping inside sequence item
                    key, val_str = kv
                    d = LineDict(line=lineno)
                    if val_str == "":
                        self.idx += 1
                        nxt = self._peek()
                        if nxt is not None and nxt[1] >= item_indent:
                            if nxt[1] == item_indent and (nxt[2] == "-" or nxt[2].startswith("- ")):
                                d.set_with_line(key, self._parse_sequence(item_indent, depth + 1), lineno)
                            elif nxt[1] > item_indent:
                                d.set_with_line(key, self._parse_block(nxt[1], depth + 1), lineno)
                            else:
                                d.set_with_line(key, None, lineno)
                        else:
                            d.set_with_line(key, None, lineno)
                    elif val_str in ("|", "|-", "|+", ">", ">-", ">+"):
                        d.set_with_line(key, self._consume_block_scalar(val_str, item_indent), lineno)
                    elif val_str.startswith("{") or val_str.startswith("["):
                        d.set_with_line(key, self._consume_flow(val_str, lineno), lineno)
                    else:
                        self.idx += 1
                        d.set_with_line(key, _parse_scalar(val_str, lineno), lineno)
                    # Continue reading sibling keys at item_indent
                    self._parse_mapping_into(d, item_indent, depth + 1)
                    lst.append_with_line(d, lineno)
                else:
                    self.idx += 1
                    lst.append_with_line(_parse_scalar(rest, lineno), lineno)
        return lst

    def _parse_mapping(self, map_indent: int, depth: int) -> LineDict:
        peek = self._peek()
        d = LineDict(line=peek[0] if peek else 1)
        self._parse_mapping_into(d, map_indent, depth)
        return d

    def _parse_mapping_into(self, d: LineDict, map_indent: int, depth: int) -> None:
        while True:
            peek = self._peek()
            if peek is None:
                break
            lineno, indent, content = peek
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ParseError("Unexpected indentation in mapping", lineno)
            if content == "-" or content.startswith("- "):
                break
            kv = _split_key_value(content, lineno)
            if kv is None:
                raise ParseError(f"Expected 'key: value' mapping entry, got: {content[:40]}", lineno)
            key, val_str = kv
            if val_str == "":
                self.idx += 1
                nxt = self._peek()
                if nxt is None or nxt[1] < map_indent:
                    d.set_with_line(key, None, lineno)
                elif nxt[1] == map_indent:
                    if nxt[2] == "-" or nxt[2].startswith("- "):
                        d.set_with_line(key, self._parse_sequence(map_indent, depth + 1), lineno)
                    else:
                        d.set_with_line(key, None, lineno)
                else:
                    d.set_with_line(key, self._parse_block(nxt[1], depth + 1), lineno)
            elif val_str in ("|", "|-", "|+", ">", ">-", ">+"):
                d.set_with_line(key, self._consume_block_scalar(val_str, map_indent), lineno)
            elif val_str.startswith("{") or val_str.startswith("["):
                d.set_with_line(key, self._consume_flow(val_str, lineno), lineno)
            else:
                self.idx += 1
                d.set_with_line(key, _parse_scalar(val_str, lineno), lineno)


def parse_yaml_documents(text: str) -> list[Any]:
    """Parse a single or multi-document YAML stream into a list of Python objects."""
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ParseError("File exceeds maximum allowed size", 1)
    raw_lines = text.splitlines()
    doc_chunks: list[list[tuple[int, str]]] = []
    current: list[tuple[int, str]] = []
    for i, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if stripped == "---" or stripped.startswith("--- "):
            if current:
                doc_chunks.append(current)
                current = []
            rest = stripped[3:].strip()
            if rest and not rest.startswith("#"):
                current.append((i, rest))
            continue
        if stripped == "..." or stripped.startswith("... "):
            if current:
                doc_chunks.append(current)
                current = []
            continue
        current.append((i, line))
    if current:
        doc_chunks.append(current)

    docs: list[Any] = []
    for chunk in doc_chunks:
        parser = _YamlDocParser(chunk)
        doc = parser.parse()
        if doc is not None:
            docs.append(doc)
    return docs
