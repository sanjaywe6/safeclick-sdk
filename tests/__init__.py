"""The SDK's own tests. They always test this working copy (src/ first on sys.path), installed or not."""

import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
