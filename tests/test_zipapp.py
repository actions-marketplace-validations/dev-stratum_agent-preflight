"""The downloaded CLI runs from one reproducible archive without an installation."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

from agent_preflight import __version__

ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts" / "build_zipapp.py"
PACKAGE = ROOT / "src" / "agent_preflight"


def _run(cwd: Path, script: Path, *args: str, status: int = 0, error: str = "") -> str:
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(script), *args],
        cwd=cwd, capture_output=True, encoding="utf-8", timeout=30,
    )
    assert result.returncode == status, result.stderr
    if error:
        assert error in result.stderr
    return result.stdout


def _build(directory: Path) -> Path:
    _run(directory.parent, BUILDER, "--output-dir", str(directory))
    app = directory / "agent-preflight.pyz"
    digest = hashlib.sha256(app.read_bytes()).hexdigest()
    assert (directory / "SHA256SUMS.txt").read_bytes() == f"{digest}  {app.name}\n".encode("ascii")
    return app


def test_reproducible_source_only_zipapp(tmp_path: Path) -> None:
    app = _build(tmp_path / "first build")
    assert app.read_bytes() == _build(tmp_path / "second build").read_bytes()
    files = {f"agent_preflight/{p.name}": p for p in PACKAGE.glob("*.py")}
    files["agent_preflight/py.typed"] = PACKAGE / "py.typed"
    files["__main__.py"] = PACKAGE / "__main__.py"
    files["LICENSE"] = ROOT / "LICENSE"
    with ZipFile(app) as archive:
        assert archive.namelist() == sorted(files)
        for member in archive.infolist():
            assert member.date_time == (1980, 1, 1, 0, 0, 0)
            assert archive.read(member) == files[member.filename].read_bytes()


def test_isolated_cli_demo_doctor_and_exit_codes(tmp_path: Path) -> None:
    app = _build(tmp_path / "download")
    project = tmp_path / "project"
    project.mkdir()
    (project / "agent_preflight.py").write_bytes(b"raise AssertionError\n")
    (project / "app.py").write_bytes(b'client.responses.create(model="gpt-4o", input=[])\n')
    doctor = json.loads(_run(project, app, "doctor", "--format", "json"))
    assert doctor["ok"] and doctor["py_typed_lf_ok"] and doctor["version"] == __version__
    demo = _run(project, app, "demo")
    assert "gpt-4.1-mini" in demo and "Realtime API" in demo
    result = _run(
        project, app, "inventory", "--no-config", "--reference-date", "2027-01-14",
        "--fail-within", "0", "app.py", status=1,
    )
    assert "app.py:1" in result and "gpt-4o" in result
    _run(project, app, "inventory", "--no-config", "--reference-date", "invalid", "app.py", status=2)
    assert sorted(p.name for p in project.iterdir()) == ["agent_preflight.py", "app.py"]


def test_builder_rejects_unreviewed_modules_and_links(tmp_path: Path) -> None:
    builder = tmp_path / "scripts" / BUILDER.name
    builder.parent.mkdir()
    shutil.copyfile(BUILDER, builder)
    package = tmp_path / "src" / PACKAGE.name
    package.mkdir(parents=True)
    for source in PACKAGE.glob("*.py"):
        (package / source.name).write_bytes(b"\n")
    (tmp_path / "LICENSE").write_bytes(b"\n")
    typed = package / "py.typed"
    typed.write_bytes(b"\n")
    extra = package / "extra.py"
    extra.write_bytes(b"raise AssertionError\n")
    _run(tmp_path, builder, status=1, error="Package modules changed")
    assert not (tmp_path / "dist").exists()
    extra.unlink()
    typed.unlink()
    try:
        typed.symlink_to(tmp_path / "LICENSE")
    except OSError:  # Windows without permission to create symbolic links.
        typed.mkdir()
    _run(tmp_path, builder, status=1, error="without links")
    assert not (tmp_path / "dist").exists()
