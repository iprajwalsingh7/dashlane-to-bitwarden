"""Entry point: python main.py --help"""
import sys

from dashlane_to_bitwarden.cli import main

if __name__ == "__main__":
    sys.exit(main())
