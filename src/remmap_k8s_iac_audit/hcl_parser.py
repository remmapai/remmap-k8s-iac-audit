"""Zero-dependency HCL/Terraform parser with accurate 1-based line tracking."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_DEPTH = 64


class HclParseError(ValueError):
    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.line = line


@dataclass
class HclString:
    """Explicit string literal (quoted or heredoc) with line number."""
    value: str
    line: int
    heredoc: bool = False


@dataclass
class HclExpr:
    """Non-literal HCL expression (variable reference, attribute access, function call, etc.)."""
    raw: str
    line: int
    call_name: str | None = None
    call_args: list[Any] = field(default_factory=list)


@dataclass
class HclAttr:
    name: str
    value: Any
    line: int


@dataclass
class HclBlock:
    block_type: str
    labels: list[str]
    attributes: dict[str, HclAttr] = field(default_factory=dict)
    blocks: list[HclBlock] = field(default_factory=list)
    line: int = 1
    end_line: int = 1

    def get_attr(self, name: str) -> HclAttr | None:
        return self.attributes.get(name)

    def get_blocks(self, block_type: str) -> list[HclBlock]:
        return [b for b in self.blocks if b.block_type == block_type]

    @property
    def display_name(self) -> str:
        if self.labels:
            return f"{self.block_type} {'.'.join(self.labels)}"
        return self.block_type


@dataclass
class HclFile:
    blocks: list[HclBlock] = field(default_factory=list)
    attributes: dict[str, HclAttr] = field(default_factory=dict)


def unwrap_value(val: Any) -> Any:
    """Unwrap HclString/lists/dicts to plain Python values where literal."""
    if isinstance(val, HclString):
        return val.value
    if isinstance(val, list):
        return [unwrap_value(v) for v in val]
    if isinstance(val, dict):
        return {k: unwrap_value(v) for k, v in val.items()}
    return val


def is_literal_string(val: Any) -> bool:
    return isinstance(val, HclString)


def _unescape_hcl_string(inner: str) -> str:
    out: list[str] = []
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            mapping = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
            out.append(mapping.get(nxt, nxt))
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


class _HclParser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.line = 1

    def _peek(self, offset: int = 0) -> str:
        idx = self.pos + offset
        return self.text[idx] if 0 <= idx < self.n else ""

    def _advance(self, count: int = 1) -> str:
        chunk = self.text[self.pos : self.pos + count]
        self.line += chunk.count("\n")
        self.pos += count
        return chunk

    def _skip_ws_and_comments(self, skip_newlines: bool = True) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in (" ", "\t", "\r") or (skip_newlines and ch == "\n"):
                self._advance(1)
            elif ch == "#":
                while self.pos < self.n and self.text[self.pos] != "\n":
                    self._advance(1)
            elif ch == "/" and self._peek(1) == "/":
                while self.pos < self.n and self.text[self.pos] != "\n":
                    self._advance(1)
            elif ch == "/" and self._peek(1) == "*":
                start_line = self.line
                self._advance(2)
                closed = False
                while self.pos < self.n:
                    if self.text[self.pos] == "*" and self._peek(1) == "/":
                        self._advance(2)
                        closed = True
                        break
                    self._advance(1)
                if not closed:
                    raise HclParseError("Unterminated block comment '/*'", start_line)
            else:
                break

    def _read_ident(self) -> str:
        start = self.pos
        while self.pos < self.n and (self.text[self.pos].isalnum() or self.text[self.pos] in ("_", "-")):
            self._advance(1)
        return self.text[start : self.pos]

    def _read_string(self) -> HclString:
        start_line = self.line
        self._advance(1)  # skip opening '"'
        chars: list[str] = []
        interp_depth = 0
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "\\" and interp_depth == 0:
                if self.pos + 1 < self.n:
                    chars.append(ch)
                    chars.append(self.text[self.pos + 1])
                    self._advance(2)
                    continue
            if ch == "$" and self._peek(1) == "{":
                interp_depth += 1
                chars.append("${")
                self._advance(2)
                continue
            if ch == "}" and interp_depth > 0:
                interp_depth -= 1
                chars.append("}")
                self._advance(1)
                continue
            if ch == '"' and interp_depth == 0:
                self._advance(1)
                return HclString(_unescape_hcl_string("".join(chars)), start_line)
            chars.append(ch)
            self._advance(1)
        raise HclParseError("Unterminated string literal", start_line)

    def _read_heredoc(self) -> HclString:
        start_line = self.line
        self._advance(2)  # skip '<<'
        indented = False
        if self._peek() == "-":
            indented = True
            self._advance(1)
        marker_start = self.pos
        while self.pos < self.n and (self.text[self.pos].isalnum() or self.text[self.pos] in ("_", "-")):
            self._advance(1)
        marker = self.text[marker_start : self.pos]
        if not marker:
            raise HclParseError("Missing heredoc marker", start_line)
        while self.pos < self.n and self.text[self.pos] != "\n":
            self._advance(1)
        if self.pos < self.n:
            self._advance(1)
        body_lines: list[str] = []
        found = False
        while self.pos < self.n:
            line_start = self.pos
            while self.pos < self.n and self.text[self.pos] != "\n":
                self._advance(1)
            raw_line = self.text[line_start : self.pos]
            if self.pos < self.n and self.text[self.pos] == "\n":
                self._advance(1)
            check = raw_line.strip() if indented else raw_line.rstrip("\r")
            if check == marker:
                found = True
                break
            body_lines.append(raw_line.rstrip("\r"))
        if not found:
            raise HclParseError(f"Unterminated heredoc '{marker}'", start_line)
        if indented and body_lines:
            non_empty = [ln for ln in body_lines if ln.strip()]
            if non_empty:
                min_ind = min(len(ln) - len(ln.lstrip(" \t")) for ln in non_empty)
                body_lines = [ln[min_ind:] if len(ln) >= min_ind else ln for ln in body_lines]
        return HclString("\n".join(body_lines), start_line, heredoc=True)

    def _read_list(self, depth: int) -> list[Any]:
        if depth > MAX_DEPTH:
            raise HclParseError("Maximum HCL nesting depth exceeded", self.line)
        start_line = self.line
        self._advance(1)  # skip '['
        items: list[Any] = []
        while self.pos < self.n:
            self._skip_ws_and_comments(skip_newlines=True)
            if self.pos >= self.n:
                raise HclParseError("Unterminated list '['", start_line)
            if self.text[self.pos] == "]":
                self._advance(1)
                return items
            items.append(self._parse_value(depth + 1))
            self._skip_ws_and_comments(skip_newlines=True)
            if self.pos < self.n and self.text[self.pos] == ",":
                self._advance(1)
            elif self.pos < self.n and self.text[self.pos] == "]":
                self._advance(1)
                return items
        raise HclParseError("Unterminated list '['", start_line)

    def _read_object(self, depth: int) -> dict[str, Any]:
        if depth > MAX_DEPTH:
            raise HclParseError("Maximum HCL nesting depth exceeded", self.line)
        start_line = self.line
        self._advance(1)  # skip '{'
        obj: dict[str, Any] = {}
        while self.pos < self.n:
            self._skip_ws_and_comments(skip_newlines=True)
            if self.pos >= self.n:
                raise HclParseError("Unterminated object '{'", start_line)
            if self.text[self.pos] == "}":
                self._advance(1)
                return obj
            if self.text[self.pos] == '"':
                key = self._read_string().value
            else:
                key = self._read_ident()
                if not key:
                    raise HclParseError("Expected key in object literal", self.line)
            self._skip_ws_and_comments(skip_newlines=True)
            if self.pos < self.n and self.text[self.pos] in ("=", ":"):
                self._advance(1)
            else:
                raise HclParseError(f"Expected '=' or ':' after key '{key}'", self.line)
            val = self._parse_value(depth + 1)
            obj[key] = val
            self._skip_ws_and_comments(skip_newlines=True)
            if self.pos < self.n and self.text[self.pos] == ",":
                self._advance(1)
        raise HclParseError("Unterminated object '{'", start_line)

    def _parse_value(self, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise HclParseError("Maximum HCL nesting depth exceeded", self.line)
        self._skip_ws_and_comments(skip_newlines=True)
        if self.pos >= self.n:
            raise HclParseError("Unexpected end of file while reading value", self.line)
        ch = self.text[self.pos]
        start_line = self.line
        if ch == '"':
            return self._read_string()
        if ch == "<" and self._peek(1) == "<":
            return self._read_heredoc()
        if ch == "[":
            return self._read_list(depth + 1)
        if ch == "{":
            return self._read_object(depth + 1)
        start = self.pos
        num_m = re.match(r"^[+-]?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?![A-Za-z0-9_])", self.text[self.pos :])
        if num_m:
            raw = num_m.group(0)
            self._advance(len(raw))
            self._skip_ws_and_comments(skip_newlines=False)
            if self.pos < self.n and self.text[self.pos] in ("+", "-", "*", "/", "?"):
                rest = self._consume_expr_tail(depth)
                return HclExpr(raw + " " + rest, start_line)
            return float(raw) if "." in raw else int(raw)

        ident = self._read_ident()
        if ident in ("true", "false", "null"):
            self._skip_ws_and_comments(skip_newlines=False)
            if self.pos >= self.n or self.text[self.pos] in ("\n", ",", "]", "}", ")", "#") or (
                self.text[self.pos] == "/" and self._peek(1) in ("/", "*")
            ):
                if ident == "true":
                    return True
                if ident == "false":
                    return False
                return None

        self._skip_ws_and_comments(skip_newlines=False)
        if ident and self.pos < self.n and self.text[self.pos] == "(":
            self._advance(1)
            args: list[Any] = []
            while self.pos < self.n:
                self._skip_ws_and_comments(skip_newlines=True)
                if self.pos < self.n and self.text[self.pos] == ")":
                    self._advance(1)
                    break
                args.append(self._parse_value(depth + 1))
                self._skip_ws_and_comments(skip_newlines=True)
                if self.pos < self.n and self.text[self.pos] == ",":
                    self._advance(1)
            raw = self.text[start : self.pos].strip()
            return HclExpr(raw, start_line, call_name=ident, call_args=args)

        self._consume_expr_tail(depth)
        raw = self.text[start : self.pos].strip()
        if not raw:
            raise HclParseError(f"Unexpected token '{self._peek()}'", start_line)
        return HclExpr(raw, start_line)

    def _consume_expr_tail(self, depth: int) -> str:
        start = self.pos
        paren = 0
        bracket = 0
        brace = 0
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == '"':
                self._read_string()
                continue
            if ch == "(":
                paren += 1
            elif ch == ")":
                if paren == 0:
                    break
                paren -= 1
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                if bracket == 0:
                    break
                bracket -= 1
            elif ch == "{":
                brace += 1
            elif ch == "}":
                if brace == 0:
                    break
                brace -= 1
            elif paren == 0 and bracket == 0 and brace == 0:
                if ch in ("\n", ","):
                    break
                if ch == "#" or (ch == "/" and self._peek(1) in ("/", "*")):
                    break
            self._advance(1)
        return self.text[start : self.pos].strip()

    def _parse_block_body(self, block: HclBlock, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise HclParseError("Maximum HCL block nesting depth exceeded", self.line)
        while self.pos < self.n:
            self._skip_ws_and_comments(skip_newlines=True)
            if self.pos >= self.n:
                raise HclParseError(f"Unterminated block '{block.block_type}'", block.line)
            if self.text[self.pos] == "}":
                block.end_line = self.line
                self._advance(1)
                return
            self._parse_statement(block.attributes, block.blocks, depth + 1)
        raise HclParseError(f"Unterminated block '{block.block_type}'", block.line)

    def _parse_statement(
        self,
        attrs: dict[str, HclAttr],
        blocks: list[HclBlock],
        depth: int,
    ) -> None:
        stmt_line = self.line
        if self.text[self.pos] == '"':
            name = self._read_string().value
        else:
            name = self._read_ident()
        if not name:
            raise HclParseError(f"Unexpected character '{self._peek()}'", stmt_line)
        self._skip_ws_and_comments(skip_newlines=False)
        if self.pos < self.n and self.text[self.pos] == "=":
            self._advance(1)
            val = self._parse_value(depth + 1)
            attrs[name] = HclAttr(name=name, value=val, line=stmt_line)
            return
        labels: list[str] = []
        while self.pos < self.n:
            self._skip_ws_and_comments(skip_newlines=False)
            if self.pos >= self.n:
                raise HclParseError(f"Unexpected end of file in block header '{name}'", stmt_line)
            ch = self.text[self.pos]
            if ch == "{":
                self._advance(1)
                blk = HclBlock(block_type=name, labels=labels, line=stmt_line)
                self._parse_block_body(blk, depth + 1)
                blocks.append(blk)
                return
            if ch == '"':
                labels.append(self._read_string().value)
            elif ch.isalpha() or ch == "_":
                labels.append(self._read_ident())
            else:
                raise HclParseError(f"Expected '{{' or block label after '{name}', got '{ch}'", self.line)
        raise HclParseError(f"Expected '{{' to open block '{name}'", stmt_line)

    def parse(self) -> HclFile:
        hcl_file = HclFile()
        while self.pos < self.n:
            self._skip_ws_and_comments(skip_newlines=True)
            if self.pos >= self.n:
                break
            self._parse_statement(hcl_file.attributes, hcl_file.blocks, 0)
        return hcl_file


def parse_hcl(text: str) -> HclFile:
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise HclParseError("File exceeds maximum allowed size", 1)
    return _HclParser(text).parse()


def extract_json_policy(val: Any) -> dict[str, Any] | None:
    """Extract a structured IAM/bucket JSON policy dict from an HclString or jsonencode(...) call."""
    if isinstance(val, HclString):
        raw = val.value.strip()
        if raw.startswith("{"):
            try:
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    if isinstance(val, HclExpr) and val.call_name == "jsonencode" and val.call_args:
        arg = unwrap_value(val.call_args[0])
        if isinstance(arg, dict):
            return arg
    return None
