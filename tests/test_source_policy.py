"""Noise and source-location regressions for Python and C-like front ends."""

from datetime import date

import pytest

from agent_preflight.models import Severity
from agent_preflight.polyglot_scanner import scan_clike_source
from agent_preflight.py_scanner import scan_python_source

DAY = date(2026, 12, 29)
CALL = 'c.responses.create(model="dall-e-3", input=[])'
JS_CALL = 'c.responses.create({model: "dall-e-3", input: []});'


def test_comments_inside_strings_do_not_suppress() -> None:
    src = 'example = "# preflight: ignore[APF001]"\n' + CALL + "\n"
    found, count = scan_python_source(src, "app.py", reference_date=DAY)
    assert count == 0 and [item.rule_id for item in found] == ["APF001"]
    js = 'const example = "// preflight: ignore[APF001]";\n' + JS_CALL
    found, count = scan_clike_source(js, "a.ts", reference_date=DAY)
    assert count == 0 and [item.rule_id for item in found] == ["APF001"]


@pytest.mark.parametrize("suffix", ["[]", "[APF999]", "[APF001", "[APF001] expires=2026-02-30", " expires=typo"])
def test_malformed_suppression_cannot_become_blanket_ignore(suffix: str) -> None:
    found, count = scan_python_source(CALL + "  # preflight: ignore" + suffix, "a.py", reference_date=DAY)
    assert len(found) == 1 and count == 0


def test_inline_and_standalone_directives_have_one_target() -> None:
    found, count = scan_python_source(CALL + "  # preflight: ignore[APF001]\n" + CALL, "a.py", reference_date=DAY)
    assert count == 1 and [item.line for item in found] == [2]
    found, count = scan_clike_source("// preflight: ignore\n" + JS_CALL + "\n" + JS_CALL, "a.ts", reference_date=DAY)
    assert count == 1 and [item.line for item in found] == [3]
    js = JS_CALL + " // preflight: ignore[APF001] owner=@team expires=2026-12-28"
    found, count = scan_clike_source(js, "a.ts", reference_date=DAY)
    assert count == 0 and found[0].suppression_expired and found[0].severity == Severity.ERROR


def test_model_keyword_location_and_unpack_deduplication() -> None:
    src = (
        'def run(c):\n'
        '    opts = {"model": "dall-e-3", "input": []}\n'
        '    c.responses.create(**opts)\n'
        '    c.responses.create(\n'
        '        model="dall-e-3",\n'
        '        input=[],\n'
        '    )\n'
    )
    found, _ = scan_python_source(src, "a.py", reference_date=DAY)
    assert [(item.rule_id, item.line) for item in found] == [("APF001", 2), ("APF001", 5)]


def test_rust_test_attributes_and_production_scope() -> None:
    src = (
        "#[test]\nfn unit() { value.unwrap(); }\n"
        '#[tokio::test(flavor = "current_thread")]\nasync fn check() { value.expect("test"); }\n'
        "#[cfg(test)] use test_helpers;\nfn production() { value.unwrap(); }\n"
    )
    found, _ = scan_clike_source(src, "lib.rs", lang="rs")
    assert [(item.rule_id, item.line) for item in found] == [("APF104", 6)]


def test_go_blank_identifier_and_known_value_only_calls() -> None:
    src = (
        'package p\nfunc demo() {\n'
        '    _ = value\n    consume()\n'
        '    _ = len(items)\n    _ = fmt.Sprintf("%d", 1)\n'
        '    _ = f.Close()\n}\n'
    )
    found, _ = scan_clike_source(src, "app.go", lang="go")
    assert [(item.rule_id, item.line) for item in found] == [("APF102", 7)]


def test_mixed_js_api_contexts_are_local_to_each_request() -> None:
    code = (
        'c.responses.create({model: "gpt-6.3-astra", tools: [], input: []});\n'
        'c.chat.completions.create({model: "gpt-6-luna", max_tokens: 12, messages: []});\n'
        'const example = {model: "gpt-6.3-astra", max_tokens: 12, tools: []};\n'
        'const payload = {model: "gpt-6.3-astra", max_tokens: 12};\n'
        'c.responses.create(payload);\n'
        'c.chat.completions.create({model: "gpt-6.3-astra", tools: []});\n'
    )
    findings, _ = scan_clike_source(code, "demo.ts", reference_date=DAY)
    assert [(item.rule_id, item.line) for item in findings] == [("APF004", 4), ("APF002", 6)]


def test_reporting_route_belongs_to_its_own_provider() -> None:
    python = (
        'import anthropic\n'
        'unrelated = "https://api.example.com/v1/organizations/cost_report"\n'
        'attached = "/v1/organizations/usage_report/messages"\n'
        'reference = "query the organizations/usage_report route"\n'
        'direct = "https://api.anthropic.com/v1/organizations/cost_report?bucket_width=1d"\n'
    )
    javascript = python.replace("import anthropic", "import client from 'anthropic';")
    for findings, _ in (
        scan_python_source(python, "client.py", reference_date=DAY),
        scan_clike_source(javascript, "client.js", reference_date=DAY),
    ):
        assert [(f.rule_id, f.line) for f in findings] == [("APF009", 3), ("APF009", 5)]


def test_large_request_with_nested_tools_keeps_top_level_fields() -> None:
    tools = ",".join('{name: "example", schema: {max_tokens: 7, tools: []}}' for _ in range(80))
    code = (
        'c.responses.create({\n'
        '    model: "gpt-6.3-astra",\n'
        f'    tools: [{tools}],\n'
        '    "max_tokens": 150\n'
        '});\n'
    )
    findings, _ = scan_clike_source(code, "request.ts", reference_date=DAY)
    assert [(item.rule_id, item.line) for item in findings] == [("APF004", 4)]


def test_reused_js_binding_names_do_not_mix_requests_or_model_values() -> None:
    code = (
        'const model = "gpt-6.3-astra";\n'
        'function first() {\n'
        '  const params: Client.Request = {model, tools: [], max_tokens: 10};\n'
        '  c.responses.create(params);\n'
        '}\n'
        'function second() {\n'
        '  const model = "gpt-6-luna";\n'
        '  const params = {model, messages: [], max_tokens: 10};\n'
        '  c.chat.completions.create(params);\n'
        '}\n'
        'c.chat.completions.create({model, tools: []});\n'
    )
    findings, _ = scan_clike_source(code, "request.ts", reference_date=DAY)
    assert [(item.rule_id, item.line) for item in findings] == [("APF004", 3), ("APF002", 11)]


def test_model_metadata_and_unknown_spreads_do_not_imply_missing_fields() -> None:
    code = (
        'const entry = {model:"claude-sonnet-5-6", label:"main"};\n'
        'client.messages.create({model:"claude-sonnet-5-6", ...options});\n'
        'client.messages.create({model:"claude-sonnet-5-6", messages:[]});\n'
    )
    findings, _ = scan_clike_source(code, "request.ts", reference_date=DAY)
    assert [(item.rule_id, item.line) for item in findings] == [("APF004", 3)]
