"""Entrypoint for python -m app.cli."""

import sys
from .runner import main

if __name__ == "__main__":
    sys.exit(main())
