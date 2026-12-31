"""Build the offline CLI and a SHA-256 manifest using Python 3.10+ alone."""

from __future__ import annotations

import argparse
import hashlib
import io
import stat
from pathlib import Path
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "agent_preflight"
APP = "agent-preflight.pyz"

# Review new modules explicitly. A local scratch file must never enter a release.
MODULES = frozenset("""
    __init__ __main__ agent_lock artifacts attack_chains cli clike_lexer codemod
    cyclonedx dep_scanner extra_lang_scanner git_inputs harness_scanner html_report
    import_graph inventory js_scanner manifest_scanner mcp_audit model_settings models
    owasp_asi polyglot_scanner project py_scanner report_diff reporting rules sarif
    scan stream_gate structured_data suppressions triage
""".split())


def check_path(path: Path, *, directory: bool = False) -> None:
    """Reject links, Windows junctions and irregular files."""
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise SystemExit("Expected regular files and directories without links.")


def build() -> bytes:
    check_path(ROOT / "src", directory=True)
    check_path(PACKAGE, directory=True)
    names = {name + ".py" for name in MODULES}
    if {path.name for path in PACKAGE.glob("*.py")} != names:
        raise SystemExit("Package modules changed. Review the module list in scripts/build_zipapp.py.")
    files = {"agent_preflight/" + name: PACKAGE / name for name in names | {"py.typed"}}
    files["__main__.py"] = PACKAGE / "__main__.py"
    files["LICENSE"] = ROOT / "LICENSE"
    output = io.BytesIO()
    with ZipFile(output, "w") as archive:
        for name, path in sorted(files.items()):
            check_path(path)
            data = path.read_bytes()
            if b"\r" in data or (path.name == "py.typed" and data != b"\n"):
                raise SystemExit("Invalid line endings in " + name)
            # Fixed timestamp, POSIX mode and uncompressed data are platform independent.
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return output.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "dist")
    target = parser.parse_args().output_dir
    data = build()
    digest = hashlib.sha256(data).hexdigest() + "  " + APP + "\n"
    target.mkdir(parents=True, exist_ok=True)
    check_path(target, directory=True)
    for path in (target / APP, target / "SHA256SUMS.txt"):
        if path.exists() or path.is_symlink():
            check_path(path)
    (target / APP).write_bytes(data)
    (target / "SHA256SUMS.txt").write_bytes(digest.encode("ascii"))
    print(digest, end="")


if __name__ == "__main__":
    main()
