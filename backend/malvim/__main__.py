"""MalVim package execution entrypoint (python -m malvim)."""

import sys
from app.cli import main

if __name__ == "__main__":
    sys.exit(main())
