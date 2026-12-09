#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Thin launcher: the ODAT source lives in src/. Put it on sys.path so the
# modules' flat imports (e.g. "from Search import Search") keep working, then
# run the real entry point. Run this from the project root so the CWD-relative
# resource folders (accounts/, resources/, conf/) resolve.
import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from odat_main import main

if __name__ == "__main__":
    main()
