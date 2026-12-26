#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Starts all examples in the current directory, and compares their output with the .txt files next to this script.

The guides show these files, so they must not contain anything that is different each time.

Usage: test_examples.py [--update]    --update writes the files again, look at the difference before you commit it
"""

import difflib, os, sys
from pathlib import Path
from subprocess import PIPE, run

# without the copies like "encrypt 2.c" that the file syncing of macOS makes
sources = sorted(file for file in Path(__file__).resolve().parent.glob("*.c") if " " not in file.name)
failed = [] if sources else ["no examples found"]
for source in sources:
    program = os.path.abspath("example_" + source.stem)
    expected_file = source.with_suffix(".txt")
    # Windows ends the lines with \r\n, this makes \n of it
    result = run([program], stdout=PIPE, universal_newlines=True)
    if result.returncode != 0:
        failed.append(source.name)
        print("%s failed with %d" % (source.name, result.returncode))
        continue
    if "--update" in sys.argv[1:]:
        expected_file.write_bytes(result.stdout.encode())
    expected = expected_file.read_bytes().decode().replace("\r\n", "\n") if expected_file.exists() else ""
    if result.stdout != expected:
        failed.append(source.name)
        print("".join(difflib.unified_diff(expected.splitlines(True), result.stdout.splitlines(True), expected_file.name, "output")))

print("%d examples, failed: %s" % (len(sources), ", ".join(failed) or "none"))
sys.exit(1 if failed else 0)
