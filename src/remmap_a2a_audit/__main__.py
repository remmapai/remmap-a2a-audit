"""Module entrypoint for python -m remmap_a2a_audit."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
