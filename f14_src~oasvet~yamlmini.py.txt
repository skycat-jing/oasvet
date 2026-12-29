"""

A small YAML subset reader for OpenAPI documents.

It handles what OpenAPI documents usually use: block mappings, block sequences,
quoted and plain scalars, inline lists and mappings, comments, block scalars and
multi-document files separated by ``---``. Anchors and aliases are not
interpreted; their text is kept as a plain string so the rules never crash on
them.
"""

from __future__ import annotations

from typing import Any, List, Optional, Tuple


class YamlError(ValueError):
    pass


Line = Tuple[int, str, int]  # indent, text, line number


def _strip_comment(text: str) -> str:
    quote = ""
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
        index += 1
    return text.rstrip()


def _split_documents(text: str) -> List[List[Line]]:
    documents: List[List[Line]] = []
    current: List[Line] = []
    for number, raw in enumerate(text.splitlines(), 1):
        if raw.startswith("\t"):
            raise YamlError(f"line {number}: tab indentation is not valid YAML")
        stripped = raw.strip()
        if stripped == "---" or stripped.startswith("--- "):
            if current:
                documents.append(current)
                current = []
            rest = stripped[3:].strip()
            if rest and not rest.startswith("#"):
                current.append((0, rest, number))
            continue
        if stripped == "..." or stripped.startswith("... "):
            if current:
                documents.append(current)
                current = []
            continue
        content = _strip_comment(raw)
        if not content.strip():
            continue
        indent = len(content) - len(content.lstrip(" "))
        current.append((indent, content.strip(), number))
    if current:
        documents.append(current)
    return documents


def _find_colon(text: str) -> int:
    """Index of the mapping separator colon, or -1."""
    quote = ""
    depth = 0
    for index, char in enumerate(text):
        if quote:
            if char == "\\" and quote == '"':
                continue
            if char == quote:
                quote = ""
            continue
        if char in ("'", '"'):
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == ":" and depth == 0:
            if index + 1 == len(text) or text[index + 1] in " \t":
                return index
    return -1


def _unquote(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        inner = text[1:-1]
        if text[0] == '"':
            inner = (
                inner.replace("\\\\", "\x00")
                .replace('\\"', '"')
                .replace("\\n", "\n")
                .replace("\\t", "\t")
                .replace("\x00", "\\")
            )
        else:
            inner = inner.replace("''", "'")
        return inner
    return text


def _split_inline(text: str) -> List[str]:
    items: List[str] = []
    current: List[str] = []
    quote = ""
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            current.append(char)
            if char == "\\" and quote == '"' and index + 1 < len(text):
                current.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote = char
            current.append(char)
        elif char in "[{":
            depth += 1
            current.append(char)
        elif char in "]}":
            depth -= 1
            current.append(char)
        elif char == "," and depth == 0:
            items.append("".join(current).strip())
            current = []
        else:
            current.append(char)
        index += 1
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    return items


def parse_scalar(text: str) -> Any:
    text = text.strip()
    if text == "":
        return None
    if text[0] in ("'", '"') and text[-1] == text[0] and len(text) >= 2:
        return _unquote(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [parse_scalar(item) for item in _split_inline(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        result = {}
        for item in _split_inline(inner):
            colon = _find_colon(item)
            if colon == -1:
                result[item.strip()] = None
            else:
                result[item[:colon].strip()] = parse_scalar(item[colon + 1:])
        return result
    if text[0] == "&":
        parts = text.split(None, 1)
        return parse_scalar(parts[1]) if len(parts) > 1 else None
    if text[0] == "*":
        return text
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if text in ("null", "Null", "NULL", "~"):
        return None
    if text.lstrip("-").isdigit() and (text.isdigit() or (text[0] == "-" and text[1:].isdigit())):
        return int(text)
    return text


class _Parser:
    def __init__(self, lines: List[Line]):
        self.lines = lines
        self.index = 0

    def peek(self) -> Optional[Line]:
        if self.index < len(self.lines):
            return self.lines[self.index]
        return None

    def parse_document(self) -> Any:
        if not self.lines:
            return None
        line = self.peek()
        if line is None:
            return None
        value = self.parse_block(line[0])
        if self.index < len(self.lines):
            raise YamlError(f"line {self.lines[self.index][2]}: unexpected indentation")
        return value

    def parse_block(self, indent: int) -> Any:
        line = self.peek()
        if line is None:
            return None
        if line[0] != indent:
            raise YamlError(f"line {line[2]}: unexpected indentation")
        if line[1] == "-" or line[1].startswith("- "):
            return self.parse_sequence(indent)
        return self.parse_mapping(indent)

    def parse_mapping(self, indent: int) -> Any:
        result: dict = {}
        while True:
            line = self.peek()
            if line is None or line[0] != indent:
                break
            if line[1] == "-" or line[1].startswith("- "):
                break
            colon = _find_colon(line[1])
            if colon == -1:
                raise YamlError(f"line {line[2]}: expected 'key: value'")
            key = _unquote(line[1][:colon].strip())
            rest = line[1][colon + 1:].strip()
            self.index += 1
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                result[key] = self.parse_block_scalar(indent, rest)
            elif rest == "":
                following = self.peek()
                if following is not None and following[0] > indent:
                    result[key] = self.parse_block(following[0])
                else:
                    result[key] = None
            else:
                result[key] = parse_scalar(rest)
        return result

    def parse_sequence(self, indent: int) -> Any:
        result: list = []
        while True:
            line = self.peek()
            if line is None or line[0] != indent:
                break
            if not (line[1] == "-" or line[1].startswith("- ")):
                break
            after = line[1][1:].strip()
            self.index += 1
            if after == "":
                following = self.peek()
                if following is not None and following[0] > indent:
                    result.append(self.parse_block(following[0]))
                else:
                    result.append(None)
                continue
            if _find_colon(after) != -1 and not after.startswith(("{", "[", '"', "'")):
                key_indent = indent + (len(line[1]) - len(after))
                self.lines.insert(self.index, (key_indent, after, line[2]))
                result.append(self.parse_mapping(key_indent))
                continue
            result.append(parse_scalar(after))
        return result

    def parse_block_scalar(self, indent: int, style: str) -> str:
        collected: List[str] = []
        while True:
            line = self.peek()
            if line is None or line[0] <= indent:
                break
            collected.append(line[1])
            self.index += 1
        if style.startswith(">"):
            return " ".join(collected)
        return "\n".join(collected)


def parse_yaml(text: str) -> List[Any]:
    """Parse a possibly multi-document YAML text into a list of documents."""
    documents: List[Any] = []
    for lines in _split_documents(text):
        parser = _Parser(list(lines))
        documents.append(parser.parse_document())
    return documents
