#!/usr/bin/env python3
"""Lexical sanity check for PowerShell files (strings, comments, brackets).

This is NOT a PowerShell parser. It catches unterminated strings and here-strings,
unclosed block comments, and mismatched brackets, including inside $( ) sub-expressions.
It cannot catch misspelled cmdlets, wrong parameters or runtime errors. Use it when
PowerShell is not available; on Windows prefer:

    [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)

Usage: python tools/check_powershell_lexical.py [files...]   (default: every .ps1/.psm1 in the repo)
"""
from __future__ import annotations

import sys
from pathlib import Path

PAIRS = {")": "(", "]": "[", "}": "{"}


def check(text: str) -> list[str]:
    errors: list[str] = []
    modes: list[tuple[str, int]] = [("code", 1)]   # (mode, line where it started)
    brackets: list[tuple[str, int, bool]] = []      # (char, line, closes_subexpression)
    i, n, line = 0, len(text), 1

    def at_line_start(pos: int) -> bool:
        return pos == 0 or text[pos - 1] == "\n"

    while i < n:
        c = text[i]
        mode = modes[-1][0]
        if mode in ("code", "sub"):
            if text.startswith("<#", i):
                modes.append(("block", line)); i += 2; continue
            if c == "#":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if c == "`":
                if i + 1 < n and text[i + 1] == "\n":
                    line += 1
                i += 2; continue
            if text.startswith("@'", i) and text[i + 2:i + 4].lstrip("\r").startswith("\n"):
                modes.append(("hsq", line)); i += 2; continue
            if text.startswith('@"', i) and text[i + 2:i + 4].lstrip("\r").startswith("\n"):
                modes.append(("hdq", line)); i += 2; continue
            if c == "'":
                modes.append(("sq", line)); i += 1; continue
            if c == '"':
                modes.append(("dq", line)); i += 1; continue
            if c in "([{":
                brackets.append((c, line, False))
            elif c in ")]}":
                if not brackets:
                    errors.append(f"line {line}: unexpected '{c}'")
                else:
                    opener, open_line, closes_sub = brackets.pop()
                    if opener != PAIRS[c]:
                        errors.append(f"line {line}: '{c}' closes '{opener}' opened on line {open_line}")
                    if closes_sub:
                        modes.pop()
        elif mode == "block":
            if text.startswith("#>", i):
                modes.pop(); i += 2; continue
        elif mode == "sq":
            if c == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2; continue
                modes.pop()
        elif mode == "hsq":
            if c == "'" and i + 1 < n and text[i + 1] == "@" and at_line_start(i):
                modes.pop(); i += 2; continue
        elif mode in ("dq", "hdq"):
            if c == "`":
                if i + 1 < n and text[i + 1] == "\n":
                    line += 1
                i += 2; continue
            if text.startswith("$(", i):
                modes.append(("sub", line)); brackets.append(("(", line, True)); i += 2; continue
            if mode == "dq" and c == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2; continue
                modes.pop()
            elif mode == "hdq" and c == '"' and i + 1 < n and text[i + 1] == "@" and at_line_start(i):
                modes.pop(); i += 2; continue
        if c == "\n":
            line += 1
        i += 1

    for mode, start in modes[1:]:
        errors.append(f"line {start}: unterminated {dict(sq='single-quoted string', dq='double-quoted string', hsq='here-string', hdq='here-string', block='block comment', sub='sub-expression').get(mode, mode)}")
    for opener, open_line, _ in brackets:
        errors.append(f"line {open_line}: '{opener}' is never closed")
    return errors


def main(argv: list[str]) -> int:
    root = Path(__file__).resolve().parent.parent
    files = [Path(a) for a in argv] or sorted(p for p in root.rglob("*") if p.suffix.lower() in (".ps1", ".psm1"))
    failed = 0
    for path in files:
        text = path.read_text(encoding="utf-8-sig").replace("\r\n", "\n")
        problems = check(text)
        non_ascii = sum(1 for ch in text if ord(ch) > 127)
        if non_ascii:
            problems.append(f"{non_ascii} non-ASCII character(s); Windows PowerShell 5.1 may misread the file without a BOM")
        label = path.relative_to(root) if path.is_relative_to(root) else path
        print(f"{'FAIL' if problems else 'ok  '}  {label}")
        for problem in problems[:20]:
            print(f"        {problem}")
        failed += bool(problems)
    print(f"\n{len(files) - failed} of {len(files)} file(s) passed the lexical check (not a full parse).")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
