"""Deterministic CycloneDX 1.6 AI-BOM JSON export and structural checks."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from agent_preflight.inventory import InventoryReport
from agent_preflight.models import TOOL_VERSION

_UUID_URN_RE = re.compile(r"^urn:uuid:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
_ALLOWED_COMPONENT_TYPES: frozenset[str] = frozenset({
    "application", "framework", "library", "container", "platform",
    "operating-system", "device", "device-driver", "firmware", "file",
    "machine-learning-model", "data", "cryptographic-asset",
})


def _deterministic_urn_uuid(material: str) -> str:
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return f"urn:uuid:{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-a{digest[17:20]}-{digest[20:32]}"


def _prop(name: str, value: str) -> dict[str, str]:
    return {"name": name, "value": value}


def build_cyclonedx_aibom(inv: InventoryReport, repo_root: Path | None = None) -> dict[str, object]:
    """Convert an offline InventoryReport into a deterministic CycloneDX 1.6 AI-BOM document."""
    components: list[dict[str, object]] = []
    services: list[dict[str, object]] = []
    used: set[str] = set()

    def unique_ref(base: str) -> str:
        candidate = base
        index = 1
        while candidate in used:
            index += 1
            candidate = f"{base}:{index}"
        used.add(candidate)
        return candidate

    for row in sorted(inv.models, key=lambda model: (model.provider, model.model_id)):
        ref = unique_ref(f"model:{row.provider}:{row.model_id}")
        props: list[dict[str, str]] = [
            _prop("agent-preflight:provider", row.provider),
            _prop("agent-preflight:is_fine_tune", "true" if row.is_fine_tune else "false"),
            _prop("agent-preflight:status", row.status),
        ]
        if row.base_model:
            props.append(_prop("agent-preflight:base_model", row.base_model))
        if row.sunset_date:
            props.append(_prop("agent-preflight:sunset_date", row.sunset_date))
        if row.days_remaining is not None:
            props.append(_prop("agent-preflight:days_remaining", str(row.days_remaining)))
        if row.replacement:
            props.append(_prop("agent-preflight:replacement", row.replacement))
        for loc in row.locations:
            props.append(_prop("agent-preflight:location", loc))
        components.append({
            "type": "machine-learning-model",
            "bom-ref": ref,
            "name": row.model_id,
            "group": row.provider,
            "properties": props,
        })

    for srv in sorted(set(inv.mcp_servers), key=lambda entry: (
        entry.source_file, entry.name, entry.transport, entry.launcher, str(entry.pinned),
    )):
        ref = unique_ref(f"mcp:{srv.source_file}:{srv.name}")
        pin_val = "unknown" if srv.pinned is None else ("true" if srv.pinned else "false")
        server: dict[str, object] = {
            "bom-ref": ref,
            "name": srv.name,
            "properties": [
                _prop("agent-preflight:kind", "mcp-server"),
                _prop("agent-preflight:transport", srv.transport),
                _prop("agent-preflight:launcher", srv.launcher),
                _prop("agent-preflight:pinned", pin_val),
                _prop("agent-preflight:source_file", srv.source_file),
            ],
        }
        if srv.transport in ("stdio", "local") and "://" not in srv.launcher:
            components.append({"type": "application", **server})
        else:
            services.append(server)

    for endpoint in sorted(inv.endpoints, key=lambda entry: str(entry["endpoint"])):
        route = str(endpoint["endpoint"])
        props = [_prop("agent-preflight:kind", "api-endpoint")]
        for key in ("sunset_date", "status", "days_remaining", "remediation"):
            if key in endpoint:
                props.append(_prop(f"agent-preflight:{key}", str(endpoint[key])))
        locations = endpoint.get("locations")
        if isinstance(locations, list):
            props.extend(_prop("agent-preflight:location", str(loc)) for loc in locations)
        services.append({"bom-ref": unique_ref(f"endpoint:{route}"), "name": route, "properties": props})

    for sk in sorted(set(inv.agent_skills)):
        ref = unique_ref(f"skill:{sk}")
        components.append({
            "type": "file",
            "bom-ref": ref,
            "name": sk,
            "properties": [
                _prop("agent-preflight:kind", "agent-skill-or-instruction"),
            ],
        })

    # Directory names are machine-specific. Keep the optional repo_root argument for API compatibility.
    doc: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "properties": [_prop("agent-preflight:reference_date", inv.reference_date)] if inv.reference_date else [],
            "component": {
                "type": "application",
                "name": "repository",
            },
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "author": "dev-stratum",
                        "name": "agent-preflight",
                        "version": TOOL_VERSION,
                    }
                ]
            },
        },
        "components": components,
    }
    if services:
        doc["services"] = services
    serial_seed = json.dumps(doc, sort_keys=True, separators=(",", ":"))
    doc["serialNumber"] = _deterministic_urn_uuid(serial_seed)
    return doc


def validate_cyclonedx_aibom(doc: dict[str, object]) -> list[str]:
    """Validate core CycloneDX 1.6 AI-BOM structural invariants."""
    errs: list[str] = []
    if doc.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat must equal 'CycloneDX'")
    if doc.get("specVersion") != "1.6":
        errs.append("specVersion must equal '1.6'")
    serial = doc.get("serialNumber")
    if not isinstance(serial, str) or not _UUID_URN_RE.match(serial):
        errs.append(f"serialNumber invalid: {serial!r}")
    if type(doc.get("version")) is not int or doc.get("version") != 1:
        errs.append("version must be integer 1")
    used: set[str] = set()
    for section in ("components", "services"):
        rows = doc.get(section, [] if section == "services" else None)
        if not isinstance(rows, list):
            errs.append(f"{section} must be a list")
            continue
        for idx, row in enumerate(rows):
            label = f"{section}[{idx}]"
            if not isinstance(row, dict):
                errs.append(f"{label} must be an object")
                continue
            kind = row.get("type")
            if section == "components" and (not isinstance(kind, str) or kind not in _ALLOWED_COMPONENT_TYPES):
                errs.append(f"{label}.type invalid")
            if not isinstance(row.get("name"), str) or not row["name"].strip():
                errs.append(f"{label}.name must be a non-empty string")
            ref = row.get("bom-ref")
            if not isinstance(ref, str) or not ref.strip() or ref in used:
                errs.append(f"{label}.bom-ref must be a unique non-empty string")
            else:
                used.add(ref)
            props = row.get("properties", [])
            if not isinstance(props, list) or any(
                not isinstance(prop, dict) or not isinstance(prop.get("name"), str)
                or not isinstance(prop.get("value"), str) for prop in props
            ):
                errs.append(f"{label}.properties must contain string name/value pairs")
    return errs
