"""Shared lexer for TypeScript, TSX, JavaScript, Go, and Rust source files."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CLikeToken:
    """Single token carrying raw spans and 1-based line/column positions."""

    kind: str
    value: str
    str_value: str
    start: int
    end: int
    line: int
    col: int


def request_kind(tokens: list[CLikeToken], argument: int) -> str:
    """Identify the API receiving a first argument, without searching the whole file."""
    if argument < 4 or tokens[argument - 1].value != "(":
        return ""
    receiver, dot, method = (token.value for token in tokens[argument - 4 : argument - 1])
    if dot not in (".", "?.") or method not in ("create", "stream"):
        return ""
    if receiver in ("responses", "messages"):
        return receiver
    if receiver == "completions" and argument >= 6 and tokens[argument - 6].value == "chat":
        return "chat"
    return ""


@dataclass(frozen=True)
class ObjectLiteral:
    """Positions of direct properties, keeping nested values in their own objects."""

    end: int
    fields: dict[str, int]
    spread: bool


def index_objects(tokens: list[CLikeToken], lang: str) -> dict[int, ObjectLiteral]:
    """Index balanced objects once, including large request bodies and quoted keys."""
    result: dict[int, ObjectLiteral] = {}
    stack: list[int] = []
    fields: dict[int, dict[str, int]] = {}
    spreads: set[int] = set()
    for i, token in enumerate(tokens):
        value = token.value
        if value in ("{", "[", "("):
            stack.append(i)
        elif stack and value in ("}", "]", ")"):
            start = stack.pop()
            if value == "}" and start in fields:
                result[start] = ObjectLiteral(i, fields.pop(start), start in spreads)
        elif stack and tokens[stack[-1]].value == "{" and tokens[i - 1].value in ("{", ","):
            start = stack[-1]
            if value == "...":
                spreads.add(start)
            elif token.kind in ("IDENT", "STR") and i + 1 < len(tokens):
                name = token.str_value if token.kind == "STR" else value
                if tokens[i + 1].value == ":" and i + 2 < len(tokens):
                    fields.setdefault(start, {})[name] = i + 2
                elif lang == "js" and token.kind == "IDENT" and tokens[i + 1].value in (",", "}"):
                    fields.setdefault(start, {})[name] = i
    return result


def _initializer(tokens: list[CLikeToken], name: int) -> int:
    """Find a simple declaration's initializer, allowing a named TypeScript type."""
    offset = name + 1
    if offset < len(tokens) and tokens[offset].value == ":":
        offset += 1
        while offset < len(tokens) and (tokens[offset].kind == "IDENT" or tokens[offset].value == "."):
            offset += 1
    if offset + 1 < len(tokens) and tokens[offset].value in ("=", ":="):
        return offset + 1
    return -1


def index_bindings(tokens: list[CLikeToken]) -> dict[int, int]:
    """Map identifier uses to simple initializers in their nearest lexical block.

    A negative index means a declaration shadows an outer value but cannot be
    resolved statically. An absent entry can still refer to an imported value.
    """
    scopes: list[dict[str, int]] = [{}]
    bindings: dict[int, int] = {}
    for i, token in enumerate(tokens):
        if token.value == "{":
            scopes.append({})
        elif token.value == "}" and len(scopes) > 1:
            scopes.pop()
        elif token.kind == "IDENT":
            if i and tokens[i - 1].value in ("const", "let", "var"):
                scopes[-1][token.value] = _initializer(tokens, i)
                continue
            for scope in reversed(scopes):
                if token.value in scope:
                    if i + 1 < len(tokens) and tokens[i + 1].value == "=" and (not i or tokens[i - 1].value != "."):
                        scope[token.value] = -1
                    bindings[i] = scope[token.value]
                    break
    return bindings


def request_contexts(tokens: list[CLikeToken], bindings: dict[int, int]) -> dict[int, set[str]]:
    """Associate each object with the API calls that directly receive it."""
    contexts: dict[int, set[str]] = {}
    for i, token in enumerate(tokens):
        if token.value == "{":
            start = i
        elif i in bindings and i + 1 < len(tokens) and tokens[i + 1].value in (",", ")"):
            start = bindings[i]
        else:
            continue
        kind = request_kind(tokens, i)
        if kind and start >= 0 and tokens[start].value == "{":
            contexts.setdefault(start, set()).add(kind)
    return contexts


_TWO_CHAR_PUNCTS: frozenset[str] = frozenset({
    ":=", "::", "=>", "->", "==", "!=", "<=", ">=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "..", "??", "?.",
})

_REGEX_PREV_PUNCT: frozenset[str] = frozenset({
    "(", "[", "{", ",", ";", ":", "=", "!", "?", "&", "|", "~", "^", "+", "-", "*", "%", "<", ">", "=>", "==", "!=",
})

_REGEX_PREV_KEYWORDS: frozenset[str] = frozenset({
    "return", "throw", "case", "typeof", "void", "delete", "in", "of", "new", "yield", "await", "else",
})


def _is_ident_start(ch: str, lang: str) -> bool:
    return ch.isalpha() or ch == "_" or (lang == "js" and ch == "$")


def _is_ident_part(ch: str, lang: str) -> bool:
    return ch.isalnum() or ch == "_" or (lang == "js" and ch == "$")


def _decode_quoted(raw_inner: str) -> str:
    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "'": "'", "`": "`"}
    out: list[str] = []
    idx = 0
    while idx < len(raw_inner):
        ch = raw_inner[idx]
        if ch == "\\" and idx + 1 < len(raw_inner):
            nxt = raw_inner[idx + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                idx += 2
                continue
        out.append(ch)
        idx += 1
    return "".join(out)


def _match_rust_raw_string(raw_src: str, pos: int) -> tuple[int, str] | None:
    if raw_src[pos] != "r":
        return None
    j = pos + 1
    hashes = 0
    n = len(raw_src)
    while j < n and raw_src[j] == "#":
        hashes += 1
        j += 1
    if j >= n or raw_src[j] != '"':
        return None
    content_start = j + 1
    closing = '"' + ("#" * hashes)
    end_idx = raw_src.find(closing, content_start)
    if end_idx == -1:
        return (n, raw_src[content_start:])
    return (end_idx + len(closing), raw_src[content_start:end_idx])


def tokenize_clike(
    raw_src: str, lang: str = "js", *, line_comments: list[tuple[int, int, str]] | None = None,
) -> list[CLikeToken]:
    """Tokenize TS/TSX/JS/Go/Rust code while skipping comments and preserving spans."""
    tokens: list[CLikeToken] = []
    n = len(raw_src)
    i = 0
    line = 1
    col = 1

    def advance_text(segment: str) -> None:
        nonlocal line, col
        nl_count = segment.count("\n")
        if nl_count > 0:
            line += nl_count
            col = len(segment) - segment.rfind("\n")
        else:
            col += len(segment)

    def can_start_regex() -> bool:
        if lang != "js":
            return False
        if not tokens:
            return True
        prev = tokens[-1]
        if prev.kind == "PUNCT" and prev.value in _REGEX_PREV_PUNCT:
            return True
        if prev.kind == "IDENT" and prev.value in _REGEX_PREV_KEYWORDS:
            return True
        return False

    while i < n:
        ch = raw_src[i]
        if ch in (" ", "\t", "\r", "\f"):
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue

        # Line comment //
        if ch == "/" and i + 1 < n and raw_src[i + 1] == "/":
            end_nl = raw_src.find("\n", i + 2)
            if line_comments is not None:
                line_comments.append((line, col - 1, raw_src[i + 2 : end_nl if end_nl >= 0 else n]))
            if end_nl == -1:
                break
            i = end_nl + 1
            line += 1
            col = 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and raw_src[i + 1] == "*":
            end_blk = raw_src.find("*/", i + 2)
            if end_blk == -1:
                break
            seg = raw_src[i : end_blk + 2]
            advance_text(seg)
            i = end_blk + 2
            continue

        # Rust raw string r#"..."#
        if lang == "rs" and ch == "r":
            raw_hit = _match_rust_raw_string(raw_src, i)
            if raw_hit is not None:
                end_pos, inner = raw_hit
                s_line, s_col = line, col
                seg = raw_src[i:end_pos]
                advance_text(seg)
                tokens.append(CLikeToken("STR", seg, inner, i, end_pos, s_line, s_col))
                i = end_pos
                continue

        # Rust lifetime vs char literal
        if lang == "rs" and ch == "'":
            if i + 1 < n and (raw_src[i + 1].isalpha() or raw_src[i + 1] == "_"):
                j = i + 2
                while j < n and (raw_src[j].isalnum() or raw_src[j] == "_"):
                    j += 1
                if j >= n or raw_src[j] != "'":
                    seg = raw_src[i:j]
                    tokens.append(CLikeToken("LIFETIME", seg, "", i, j, line, col))
                    advance_text(seg)
                    i = j
                    continue

        # JS regex literal /.../flags
        if lang == "js" and ch == "/" and can_start_regex():
            j = i + 1
            in_cls = False
            closed = False
            while j < n:
                rc = raw_src[j]
                if rc == "\n":
                    break
                if rc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if rc == "[":
                    in_cls = True
                elif rc == "]":
                    in_cls = False
                elif rc == "/" and not in_cls:
                    j += 1
                    while j < n and raw_src[j].isalpha():
                        j += 1
                    closed = True
                    break
                j += 1
            if closed:
                seg = raw_src[i:j]
                tokens.append(CLikeToken("REGEX", seg, "", i, j, line, col))
                advance_text(seg)
                i = j
                continue

        # Quoted strings & JS/Go backtick strings
        if ch in ('"', "'", "`"):
            quote = ch
            s_line, s_col = line, col
            j = i + 1
            raw_backtick = quote == "`" and lang == "go"
            while j < n:
                sc = raw_src[j]
                if not raw_backtick and sc == "\\" and j + 1 < n:
                    j += 2
                    continue
                if sc == quote:
                    j += 1
                    break
                j += 1
            seg = raw_src[i:j]
            inner_raw = seg[1:-1] if len(seg) >= 2 and seg[-1] == quote else seg[1:]
            decoded = inner_raw if raw_backtick else _decode_quoted(inner_raw)
            tokens.append(CLikeToken("STR", seg, decoded, i, j, s_line, s_col))
            advance_text(seg)
            i = j
            continue

        # Numbers
        if ch.isdigit():
            s_line, s_col = line, col
            j = i + 1
            while j < n and (raw_src[j].isalnum() or raw_src[j] in ("_", ".")):
                if raw_src[j] == "." and j + 1 < n and raw_src[j + 1] == ".":
                    break
                j += 1
            seg = raw_src[i:j]
            tokens.append(CLikeToken("NUM", seg, "", i, j, s_line, s_col))
            advance_text(seg)
            i = j
            continue

        # Identifiers
        if _is_ident_start(ch, lang):
            s_line, s_col = line, col
            j = i + 1
            while j < n and _is_ident_part(raw_src[j], lang):
                j += 1
            seg = raw_src[i:j]
            tokens.append(CLikeToken("IDENT", seg, "", i, j, s_line, s_col))
            advance_text(seg)
            i = j
            continue

        # Punctuation (3-char, 2-char, 1-char)
        s_line, s_col = line, col
        if i + 3 <= n and raw_src[i : i + 3] in ("===", "!==", "..."):
            seg = raw_src[i : i + 3]
            tokens.append(CLikeToken("PUNCT", seg, "", i, i + 3, s_line, s_col))
            advance_text(seg)
            i += 3
            continue
        if i + 2 <= n and raw_src[i : i + 2] in _TWO_CHAR_PUNCTS:
            seg = raw_src[i : i + 2]
            tokens.append(CLikeToken("PUNCT", seg, "", i, i + 2, s_line, s_col))
            advance_text(seg)
            i += 2
            continue
        tokens.append(CLikeToken("PUNCT", ch, "", i, i + 1, s_line, s_col))
        advance_text(ch)
        i += 1

    return tokens
