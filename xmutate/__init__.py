# Copyright 2026 XMOS LIMITED.
# This Software is subject to the terms of the XMOS Public Licence: Version 1.
"""Mutation testing by changing source text. See ``mutate`` and ``python -m xmutate --help``."""
from .languages import LANGUAGES, language_for
from .mutate import candidates, main

__all__ = ["LANGUAGES", "candidates", "language_for", "main"]
