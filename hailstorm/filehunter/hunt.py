#!/usr/bin/env python3
"""Entry point: python hunt.py --help"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from filehunter.cli import main

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nStopped.", file=sys.stderr)
        sys.exit(130)
