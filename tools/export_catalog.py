#!/usr/bin/env python3
"""Export the finding catalog from AD-Sentinel.Core.psm1 to src/app/catalog.json.

The PowerShell module is the single source of truth for finding titles, base risk
values and regulatory mappings. Run this after editing the catalog in the module.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "src" / "AD-Sentinel.Core.psm1"
TARGET = ROOT / "src" / "app" / "catalog.json"


def parse_catalog(text: str) -> dict:
    start = text.index("$script:SentinelCatalog = [ordered]@{")
    end = text.index("$script:LegacySeverityPenalty")
    block = text[start:end]
    catalog: dict[str, dict] = {}
    for match in re.finditer(r"'([A-Z]{3,4}-\d{2})' = @\{(.*?)\n    \}", block, re.S):
        body = match.group(2)

        def scalar(name: str) -> str:
            m = re.search(rf"{name}\s*=\s*(['\"])(.*?)\1\s*$", body, re.M)
            if not m:
                raise ValueError(f"{match.group(1)}: missing {name}")
            return m.group(2).replace("$CFR", "45 CFR §").replace("''", "'")

        def listing(name: str) -> list[str]:
            m = re.search(rf"{name}\s*=\s*@\((.*?)\)", body)
            return re.findall(r"'([^']+)'", m.group(1)) if m else []

        def number(name: str) -> int:
            return int(re.search(rf"{name}\s*=\s*(\d+)", body).group(1))

        catalog[match.group(1)] = {
            "title": scalar("Title"),
            "category": scalar("Category"),
            "severity": scalar("BaseSeverity"),
            "stride": listing("STRIDE"),
            "cia": listing("CIA"),
            "likelihood": number("BaseLikelihood"),
            "impact": number("BaseImpact"),
            "hipaa": scalar("HIPAA"),
            "pcidss": scalar("PCIDSS"),
            "recommendation": scalar("Recommendation"),
        }
    return catalog


def main() -> int:
    catalog = parse_catalog(MODULE.read_text(encoding="utf-8"))
    if "--check" in sys.argv:
        current = json.loads(TARGET.read_text(encoding="utf-8"))
        if current != catalog:
            print("catalog.json is out of date; run tools/export_catalog.py", file=sys.stderr)
            return 1
        print(f"catalog.json matches the module ({len(catalog)} entries)")
        return 0
    TARGET.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {len(catalog)} catalog entries to {TARGET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
