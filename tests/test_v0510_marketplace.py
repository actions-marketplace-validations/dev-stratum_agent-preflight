from __future__ import annotations

from pathlib import Path

from agent_preflight.structured_data import parse_yaml_lite

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_action_marketplace_metadata_constraints() -> None:
    raw = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    doc = parse_yaml_lite(raw)
    assert isinstance(doc.data, dict)
    name = str(doc.data.get("name", ""))
    desc = str(doc.data.get("description", ""))
    assert name and name.lower() != "agent-preflight"
    assert 0 < len(desc) < 125
    branding = doc.data.get("branding")
    assert isinstance(branding, dict)
    assert branding.get("icon") == "shield"
    assert branding.get("color") == "blue"
