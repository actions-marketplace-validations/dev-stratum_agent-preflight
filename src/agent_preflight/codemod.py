"""Span-accurate AST (Python) and token-span (TS/JS/Go) deterministic codemods."""

from __future__ import annotations

import ast
import difflib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from agent_preflight.clike_lexer import CLikeToken, request_kind, tokenize_clike
from agent_preflight.reporting import portable_path
from agent_preflight.rules import (
    GPT62_PLUS_MODELS,
    GPT63_MODELS,
    SAFE_AUTO_MODEL_MIGRATIONS,
    normalize_model_key,
)


@dataclass(frozen=True)
class CodemodPatch:
    """Unified diff preview and rewritten output for a single file."""

    file_path: str
    changes: int
    diff: str
    updated_source: str


@dataclass(frozen=True)
class _SpanEdit:
    start: int
    end: int
    replacement: str
    note: str


class _LineByteIndex:
    """Convert Python AST (lineno, UTF-8 byte col_offset) to character offsets."""

    def __init__(self, raw_src: str) -> None:
        self._lines = raw_src.splitlines(keepends=True)
        self._starts: list[int] = []
        cursor = 0
        for line_txt in self._lines:
            self._starts.append(cursor)
            cursor += len(line_txt)
        self._src_len = len(raw_src)

    def offset(self, lineno: int, col_bytes: int) -> int:
        if lineno < 1 or lineno > len(self._lines):
            return self._src_len
        line_txt = self._lines[lineno - 1]
        prefix_bytes = line_txt.encode("utf-8")[:col_bytes]
        char_col = len(prefix_bytes.decode("utf-8", errors="replace"))
        return self._starts[lineno - 1] + char_col


def _apply_non_overlapping(raw_src: str, edits: list[_SpanEdit]) -> tuple[str, int]:
    if not edits:
        return (raw_src, 0)
    ordered = sorted(edits, key=lambda e: (e.start, e.end))
    kept: list[_SpanEdit] = []
    last_end = -1
    for item in ordered:
        if item.start < 0 or item.end < item.start or item.end > len(raw_src):
            continue
        if item.start < last_end:
            continue
        kept.append(item)
        last_end = item.end
    if not kept:
        return (raw_src, 0)
    updated = raw_src
    for item in reversed(kept):
        updated = updated[: item.start] + item.replacement + updated[item.end :]
    return (updated, len(kept))


def _kw_removal_span(raw_src: str, start: int, end: int) -> tuple[int, int]:
    """Expand a keyword-argument span to cleanly eat an adjacent comma and whitespace."""
    n = len(raw_src)
    r = end
    while r < n and raw_src[r] in (" ", "\t"):
        r += 1
    if r < n and raw_src[r] == ",":
        r += 1
        while r < n and raw_src[r] in (" ", "\t"):
            r += 1
        if r < n and raw_src[r] == "\r":
            r += 1
        if r < n and raw_src[r] == "\n":
            r += 1
            while r < n and raw_src[r] in (" ", "\t"):
                r += 1
        return (start, r)
    # Python permits a trailing comma. Leaving it avoids overlapping adjacent removals.
    return (start, end)


def _call_tail(func_node: ast.AST) -> str:
    parts: list[str] = []
    cur: ast.AST | None = func_node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return ".".join(parts)


def _extract_model_str(call_node: ast.Call) -> str | None:
    for kw in call_node.keywords:
        if kw.arg == "model" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            return kw.value.value
    return None


def _is_constant(expr: ast.expr, value: str) -> bool:
    return isinstance(expr, ast.Constant) and expr.value == value


def _file_imports_module(tree: ast.Module, module_name: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == module_name or alias.name.startswith(module_name + "."):
                    return True
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == module_name or node.module.startswith(module_name + "."):
                return True
    return False


def _transform_python_ast(raw_src: str, allow_model_migrations: bool = False) -> tuple[str, int]:
    try:
        tree = ast.parse(raw_src)
    except SyntaxError:
        return (raw_src, 0)

    idx = _LineByteIndex(raw_src)
    has_anthropic_import = _file_imports_module(tree, "anthropic")
    edits: list[_SpanEdit] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        tail = "." + _call_tail(node.func)
        is_responses = tail.endswith((".responses.create", ".responses.stream"))
        is_chat = tail.endswith(".chat.completions.create")
        is_messages = tail.endswith((".messages.create", ".messages.stream"))
        if not (is_responses or is_chat or is_messages):
            continue
        model_raw = _extract_model_str(node)
        model_id = model_raw.strip().lower() if model_raw else ""
        is_anthropic_call = is_messages and (
            model_id.startswith("claude-") or (has_anthropic_import and not model_id)
        )
        replacement_model = SAFE_AUTO_MODEL_MIGRATIONS.get(model_id) if allow_model_migrations else None
        model_norm = normalize_model_key(replacement_model or model_id)
        is_gpt62_plus = model_norm in GPT62_PLUS_MODELS
        is_gpt63 = model_norm in GPT63_MODELS
        is_gpt61_sol = model_norm == "gpt-6.1-sol"

        kw_map: dict[str, ast.keyword] = {}
        for kw in node.keywords:
            if kw.arg is not None:
                kw_map[kw.arg] = kw
        if len(kw_map) != len(node.keywords):
            # An unpacked mapping can already supply a replacement keyword.
            continue

        if allow_model_migrations and model_raw is not None and (is_responses or is_chat or is_anthropic_call):
            if replacement_model is not None and "model" in kw_map:
                mv = kw_map["model"].value
                vs = idx.offset(mv.lineno, mv.col_offset)
                ve = idx.offset(mv.end_lineno or mv.lineno, mv.end_col_offset or mv.col_offset)
                quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                edits.append(_SpanEdit(vs, ve, f"{quote}{replacement_model}{quote}", "opt-in model migration"))

        if is_responses:
            if "response_format" in kw_map and "text" not in kw_map:
                kw = kw_map["response_format"]
                if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                    val_s = idx.offset(kw.value.lineno, kw.value.col_offset)
                    val_e = idx.offset(kw.value.end_lineno or kw.value.lineno, kw.value.end_col_offset or kw.value.col_offset)
                    k_s = idx.offset(kw.lineno, kw.col_offset)
                    k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                    expr_src = raw_src[val_s:val_e]
                    edits.append(_SpanEdit(k_s, k_e, f'text={{"format": {expr_src}}}', "response_format->text.format"))

            if "max_tokens" in kw_map and "max_output_tokens" not in kw_map:
                kw = kw_map["max_tokens"]
                k_s = idx.offset(kw.lineno, kw.col_offset)
                edits.append(_SpanEdit(k_s, k_s + len("max_tokens"), "max_output_tokens", "output limit"))

            if (
                "prompt_cache_retention" in kw_map and "prompt_cache_options" not in kw_map
                and _is_constant(kw_map["prompt_cache_retention"].value, "30m")
            ):
                kw = kw_map["prompt_cache_retention"]
                if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                    k_s = idx.offset(kw.lineno, kw.col_offset)
                    k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                    edits.append(_SpanEdit(k_s, k_e, 'prompt_cache_options={"ttl": "30m"}', "prompt_cache_retention"))

            if is_gpt62_plus and "instructions" in kw_map and "input" in kw_map:
                inst_kw = kw_map["instructions"]
                inp_kw = kw_map["input"]
                if (
                    isinstance(inp_kw.value, ast.List) and isinstance(inst_kw.value, (ast.Constant, ast.Name))
                    and inst_kw.end_lineno is not None and inst_kw.end_col_offset is not None
                ):
                    i_vs = idx.offset(inst_kw.value.lineno, inst_kw.value.col_offset)
                    i_ve = idx.offset(inst_kw.value.end_lineno or inst_kw.value.lineno, inst_kw.value.end_col_offset or inst_kw.value.col_offset)
                    inst_expr = raw_src[i_vs:i_ve]
                    inp_open = idx.offset(inp_kw.value.lineno, inp_kw.value.col_offset)
                    if inp_open < len(raw_src) and raw_src[inp_open] == "[":
                        k_s = idx.offset(inst_kw.lineno, inst_kw.col_offset)
                        k_e = idx.offset(inst_kw.end_lineno, inst_kw.end_col_offset)
                        rm_s, rm_e = _kw_removal_span(raw_src, k_s, k_e)
                        sep = ", " if inp_kw.value.elts else ""
                        insert_txt = f'{{"role": "developer", "content": {inst_expr}}}{sep}'
                        edits.append(_SpanEdit(inp_open + 1, inp_open + 1, insert_txt, "instructions->developer"))
                        edits.append(_SpanEdit(rm_s, rm_e, "", "remove uncached instructions"))

        if (is_gpt62_plus or is_gpt61_sol) and "reasoning" in kw_map:
            r_val = kw_map["reasoning"].value
            if isinstance(r_val, ast.Dict):
                for dict_k, dict_v in zip(r_val.keys, r_val.values):
                    if isinstance(dict_k, ast.Constant) and isinstance(dict_v, ast.Constant) and isinstance(dict_v.value, str):
                        if dict_k.value == "effort" and dict_v.value in ("none", "minimal"):
                            vs = idx.offset(dict_v.lineno, dict_v.col_offset)
                            ve = idx.offset(dict_v.end_lineno or dict_v.lineno, dict_v.end_col_offset or dict_v.col_offset)
                            quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                            edits.append(_SpanEdit(vs, ve, f"{quote}low{quote}", "reasoning.effort->low"))
                        elif is_gpt63 and dict_k.value == "mode" and dict_v.value == "pro":
                            vs = idx.offset(dict_v.lineno, dict_v.col_offset)
                            ve = idx.offset(dict_v.end_lineno or dict_v.lineno, dict_v.end_col_offset or dict_v.col_offset)
                            quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                            edits.append(_SpanEdit(vs, ve, f"{quote}standard{quote}", "reasoning.mode pro->standard"))

        if is_gpt63 and "service_tier" in kw_map:
            st_val = kw_map["service_tier"].value
            if isinstance(st_val, ast.Constant) and st_val.value == "ultrafast":
                vs = idx.offset(st_val.lineno, st_val.col_offset)
                ve = idx.offset(st_val.end_lineno or st_val.lineno, st_val.end_col_offset or st_val.col_offset)
                quote = raw_src[vs] if vs < len(raw_src) and raw_src[vs] in ("'", '"') else '"'
                edits.append(_SpanEdit(vs, ve, f"{quote}fast{quote}", "ultrafast->fast"))

        if is_anthropic_call:
            if "output_format" in kw_map and "output_config" not in kw_map:
                kw = kw_map["output_format"]
                if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                    val_s = idx.offset(kw.value.lineno, kw.value.col_offset)
                    val_e = idx.offset(kw.value.end_lineno or kw.value.lineno, kw.value.end_col_offset or kw.value.col_offset)
                    k_s = idx.offset(kw.lineno, kw.col_offset)
                    k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                    edits.append(_SpanEdit(k_s, k_e, f'output_config={{"format": {raw_src[val_s:val_e]}}}', "output_format->output_config.format"))
            for removed_kw in ("temperature", "top_p", "top_k"):
                if removed_kw in kw_map and isinstance(kw_map[removed_kw].value, ast.Constant):
                    kw = kw_map[removed_kw]
                    if kw.lineno is not None and kw.end_lineno is not None and kw.end_col_offset is not None:
                        k_s = idx.offset(kw.lineno, kw.col_offset)
                        k_e = idx.offset(kw.end_lineno, kw.end_col_offset)
                        rm_s, rm_e = _kw_removal_span(raw_src, k_s, k_e)
                        edits.append(_SpanEdit(rm_s, rm_e, "", f"remove {removed_kw}"))

    updated, count = _apply_non_overlapping(raw_src, edits)
    if count:
        try:
            ast.parse(updated)
        except SyntaxError:
            return raw_src, 0
    return updated, count


def _delimiter_pairs(tokens: list[CLikeToken]) -> dict[int, int]:
    """Match brackets once and decline edits on unbalanced input."""
    closes = {"(": ")", "[": "]", "{": "}"}
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for i, token in enumerate(tokens):
        if token.kind != "PUNCT":
            continue
        if token.value in closes:
            stack.append(i)
        elif token.value in closes.values():
            if not stack or closes[tokens[stack[-1]].value] != token.value:
                return {}
            pairs[stack.pop()] = i
    return {} if stack else pairs


def _object_fields(
    tokens: list[CLikeToken], start: int, pairs: dict[int, int],
) -> dict[str, tuple[int, int]]:
    """Map top-level keys to their token spans. Skip spreads, computed keys and duplicates."""
    end = pairs[start]
    fields: dict[str, tuple[int, int]] = {}
    i = start + 1
    while i < end:
        token = tokens[i]
        if token.kind not in ("IDENT", "STR") or i + 1 >= end or tokens[i + 1].value != ":":
            return {}
        key = token.str_value if token.kind == "STR" else token.value
        if key in fields:
            return {}
        j = i + 2
        while j < end and tokens[j].value != ",":
            j = pairs.get(j, j) + 1
        if j == i + 2:
            return {}
        fields[key] = (i, j - 1)
        i = j + 1
    return fields


def _literal_field(
    tokens: list[CLikeToken], fields: dict[str, tuple[int, int]], key: str,
) -> CLikeToken | None:
    if key not in fields:
        return None
    start, last = fields[key]
    return tokens[last] if last == start + 2 and tokens[last].kind == "STR" else None


def _rename(token: CLikeToken, value: str) -> str:
    quote = token.value[0] if token.kind == "STR" else ""
    return f"{quote}{value}{quote}"


def _go_imports_time(tokens: list[CLikeToken], pairs: dict[int, int]) -> bool:
    for i, token in enumerate(tokens[:-1]):
        if token.value != "import":
            continue
        if tokens[i + 1].kind == "STR" and tokens[i + 1].str_value == "time":
            return True
        if tokens[i + 1].value == "(":
            for j in range(i + 2, pairs.get(i + 1, i + 1)):
                prev = tokens[j - 1]
                if tokens[j].kind == "STR" and tokens[j].str_value == "time" and (
                    prev.value in ("(", ";") or prev.kind == "STR"
                ):
                    return True
    return False


def _transform_clike_tokens(raw_src: str, lang: str, allow_model_migrations: bool = False) -> tuple[str, int]:
    tokens = tokenize_clike(raw_src, lang=lang)
    pairs = _delimiter_pairs(tokens)
    edits: list[_SpanEdit] = []
    if lang == "go":
        if _go_imports_time(tokens, pairs):
            for start, end in pairs.items():
                if start >= 3 and end == start + 1 and [t.value for t in tokens[start - 3 : end]] == [
                    "http", ".", "Client", "{",
                ]:
                    pos = tokens[start].end
                    edits.append(_SpanEdit(pos, pos, "Timeout: 30 * time.Second", "go http.Client timeout"))
        return _apply_non_overlapping(raw_src, edits)

    for start in pairs:
        if tokens[start].value != "{":
            continue
        receiver = request_kind(tokens, start)
        if not receiver:
            continue
        fields = _object_fields(tokens, start, pairs)
        model = _literal_field(tokens, fields, "model")
        model_id = model.str_value.lower().strip() if model else ""
        if receiver == "messages" and not model_id.startswith("claude-"):
            continue
        if allow_model_migrations and model is not None:
            replacement = SAFE_AUTO_MODEL_MIGRATIONS.get(model_id)
            if replacement:
                edits.append(_SpanEdit(model.start, model.end, _rename(model, replacement), "opt-in model migration"))
                model_id = replacement
        tier = _literal_field(tokens, fields, "service_tier")
        if normalize_model_key(model_id) in GPT63_MODELS and tier is not None and tier.str_value == "ultrafast":
            edits.append(_SpanEdit(tier.start, tier.end, _rename(tier, "fast"), "ultrafast->fast"))
        if receiver == "responses" and "max_tokens" in fields and "max_output_tokens" not in fields:
            key = tokens[fields["max_tokens"][0]]
            edits.append(_SpanEdit(key.start, key.end, _rename(key, "max_output_tokens"), "output limit"))
        if receiver == "messages" and "output_format" in fields and "output_config" not in fields:
            first, last = fields["output_format"]
            key = tokens[first]
            value_start, value_end = tokens[first + 2].start, tokens[last].end
            separator = raw_src[key.end:value_start]
            value = raw_src[value_start:value_end]
            updated = f"{_rename(key, 'output_config')}{separator}{{ format: {value} }}"
            edits.append(_SpanEdit(key.start, value_end, updated, "output_config.format"))
    return _apply_non_overlapping(raw_src, edits)


def transform_source(raw_src: str, file_label: str, *, allow_model_migrations: bool = False) -> tuple[str, int]:
    """Apply safe, span-accurate codemods without rewriting comments or unrelated strings."""
    suffix = Path(file_label).suffix.lower()
    if suffix == ".py":
        return _transform_python_ast(raw_src, allow_model_migrations=allow_model_migrations)
    if suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
        return _transform_clike_tokens(raw_src, "js", allow_model_migrations=allow_model_migrations)
    if suffix == ".go":
        return _transform_clike_tokens(raw_src, "go", allow_model_migrations=allow_model_migrations)
    return (raw_src, 0)


def run_codemods(
    target_files: Iterable[Path],
    apply_changes: bool = False,
    *,
    allow_model_migrations: bool = False,
    root_dir: Path | None = None,
) -> list[CodemodPatch]:
    """Generate diffs (and optionally write updated files in-place) for codemod matches."""
    patches: list[CodemodPatch] = []
    for raw_file in target_files:
        try:
            raw_bytes = raw_file.read_bytes()
            raw_src = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            continue
        label = portable_path(raw_file.as_posix(), root_dir or Path.cwd())
        updated, change_count = transform_source(
            raw_src,
            raw_file.as_posix(),
            allow_model_migrations=allow_model_migrations,
        )
        if change_count <= 0 or updated == raw_src:
            continue
        final_src = updated
        if raw_bytes.startswith(b"\xef\xbb\xbf"):
            final_src = "\ufeff" + final_src
        diff_lines = difflib.unified_diff(
            raw_src.replace("\r\n", "\n").splitlines(keepends=True),
            updated.replace("\r\n", "\n").splitlines(keepends=True),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
        )
        diff_text = "".join(
            line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
            for line in diff_lines
        )
        if apply_changes:
            raw_file.write_bytes(final_src.encode("utf-8"))
        patches.append(
            CodemodPatch(
                file_path=label,
                changes=change_count,
                diff=diff_text,
                updated_source=final_src,
            )
        )
    return patches
