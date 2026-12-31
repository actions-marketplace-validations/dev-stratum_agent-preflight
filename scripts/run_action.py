"""Load only the Action's package and the isolated interpreter's standard library."""

import sys
from pathlib import Path

if not (sys.flags.isolated and sys.flags.no_site):
    raise SystemExit("The Action requires isolated Python with -I -S.")

# Keep the working directory for relative input paths and Git operations.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_preflight.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
