"""The old path of `projects/bw1/mac_crosscheck.py`, for scripts that still start it from here."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from projects.bw1.mac_crosscheck import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
