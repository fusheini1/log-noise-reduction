#!/usr/bin/env python3
"""Backward-compatible entry point for log_parser.py.

Thin wrapper: delegates to the production CLI (``log_noise_reduction.cli``)
so ``python log_parser.py --input FILE --output OUT.json`` works exactly like
``python -m log_noise_reduction.cli``.
"""

import sys

from log_noise_reduction.cli import main

if __name__ == "__main__":
    sys.exit(main())
