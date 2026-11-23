"""Entrypoint when invoked via `python -m schemaguardian`."""

import sys
from schemaguardian.cli import main

if __name__ == "__main__":
    sys.exit(main())
