#!/usr/bin/env python3
"""
AD-Sentinel Local AI Executive Summary Generator (Ollama Integration).
Uses only Python 3 standard library modules (zero external dependencies).
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


SYSTEM_PROMPT = """You are a senior healthcare cybersecurity advisor writing a concise Executive Summary for a Clinic Manager.
STRICT GUARDRAILS:
1. Use ONLY the exact numbers, finding IDs, and risk scores provided in the JSON input. Do NOT invent findings, accounts, or probabilities.
2. NEVER claim that the organization is 'HIPAA Certified' or '100% PCI-DSS Compliant'. State clearly that automated checks evaluate technical Active Directory controls only.
3. Structure your response into four short plain-English sections:
   - Overall Security Posture & Backup Readiness
   - Top Priority Risks to Review First (Why They Matter to Clinic Operations)
   - Recommended Defensive Actions (Non-Disruptive)
   - Scope & Compliance Limitations
"""


def sanitize_findings_for_llm(state_data: dict, anonymize: bool = False) -> dict:
    """Extracts only aggregate metrics and sanitized finding summaries for local LLM inference."""
    assessment = state_data.get("Assessment", {})
    gate = state_data.get("BackupSafetyGate", {})
    findings = assessment.get("Findings", [])

    sanitized_list = []
    for idx, f in enumerate(findings, start=1):
        ident = f.get("TargetIdentity", "unknown")
        if anonymize:
            ident = f"Account_{idx:02d}_{f.get('Category', 'Obj').replace(' ', '')}"
        sanitized_list.append({
            "FindingID": f.get("FindingID"),
            "Category": f.get("Category"),
            "Target": ident,
            "Severity": f.get("Severity"),
            "RiskScore": f.get("RiskScoreText") or (f"{f.get('RiskScore')}/25" if f.get("RiskScore") else "unscored"),
            "STRIDE": f.get("STRIDE"),
            "CIA": f.get("CIA"),
            "Rationale": f.get("RiskRationale"),
            "RecommendedFix": f.get("RemediationAction"),
        })

    return {
        "Domain": assessment.get("Domain", "Healthclinic.local"),
        "ComplianceScore": (
            f"{assessment.get('LegacyScore')}/100 (Grade {assessment.get('LegacyGrade', 'F')})"
            if assessment.get("LegacyScore") is not None
            else f"not available (Grade {assessment.get('LegacyGrade', 'INCOMPLETE')})"
        ),
        "Coverage": assessment.get("CoverageStatus", "Unknown"),
        "CoverageNotes": assessment.get("CoverageNotes") or [],
        "MaxRiskScore": f"{assessment.get('MaxRiskScore', 0)}/25",
        "MeanRiskScore": f"{assessment.get('AverageRiskScore', 0)}/25",
        "TotalFindings": len(findings),
        "BackupSafetyGateStatus": gate.get("Status", "BLOCKED"),
        "BackupSafetyGateMessage": gate.get("Message", ""),
        "Findings": sanitized_list,
    }


def build_deterministic_fallback(clean_payload: dict) -> str:
    """Provides a reliable, accurate executive brief if local Ollama is not running."""
    findings = clean_payload.get("Findings", [])
    top_findings = sorted(
        findings,
        key=lambda x: int(str(x.get("RiskScore", "0/25")).split("/")[0]) if str(x.get("RiskScore", "")).split("/")[0].isdigit() else 0,
        reverse=True,
    )[:4]

    top_lines = "\n".join(
        f"  * [{f['FindingID']} | Risk {f['RiskScore']} | {f['Severity']}] {f['Target']} ({f['Category']}): {f['Rationale']}"
        for f in top_findings
    ) or "  * No active findings detected."

    return (
        f"1. OVERALL SECURITY POSTURE & BACKUP READINESS\n"
        f"   Domain {clean_payload['Domain']} scored {clean_payload['ComplianceScore']} with {clean_payload['TotalFindings']} "
        f"finding(s) (Peak Risk: {clean_payload['MaxRiskScore']}, Mean Risk: {clean_payload['MeanRiskScore']}). "
        f"Scan coverage: {clean_payload.get('Coverage', 'Unknown')}"
        f"{' (' + '; '.join(clean_payload['CoverageNotes']) + ')' if clean_payload.get('CoverageNotes') else ''}. "
        f"Disaster Recovery Gate Status: {clean_payload['BackupSafetyGateStatus']} ({clean_payload['BackupSafetyGateMessage']}).\n\n"
        f"2. TOP PRIORITY RISKS TO REVIEW FIRST\n"
        f"{top_lines}\n\n"
        f"3. RECOMMENDED DEFENSIVE ACTIONS\n"
        f"   - Complete a verified Windows Server SystemState backup before authorizing automated fixes.\n"
        f"   - Remove unapproved accounts from Tier-0 administrative groups via their immediate parent group.\n"
        f"   - For clinical service accounts (such as EMR sync), enforce AES-only Kerberos encryption (0x18) and rotate passwords rather than deleting active SPNs.\n\n"
        f"4. SCOPE & COMPLIANCE LIMITATIONS\n"
        f"   This assessment evaluates automated Active Directory technical safeguards mapped to HIPAA 45 CFR 164.308/312 and PCI-DSS v4.0. "
        f"It does not constitute formal regulatory certification or replace physical/administrative HIPAA audits."
    )


def query_ollama(endpoint: str, model: str, clean_payload: dict, timeout: int) -> tuple[str, str]:
    host = (urllib.parse.urlsplit(endpoint).hostname or "").lower()
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Refusing non-local AI endpoint; scan data stays on this machine.")
    prompt_text = (
        f"{SYSTEM_PROMPT}\n\n"
        f"AUDIT TELEMETRY JSON:\n{json.dumps(clean_payload, indent=2)}\n\n"
        f"Write the 4-section plain-English Executive Summary now:"
    )
    req_body = json.dumps({
        "model": model,
        "prompt": prompt_text,
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 450},
    }).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=req_body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
        response_text = raw.get("response", "").strip()
        if not response_text:
            raise ValueError("Empty response from Ollama endpoint.")
        # Guardrail filter: strip any accidental claims of certification
        response_text = re.sub(
            r"(?i)\b(hipaa|pci-dss)\s+certified\b",
            "aligned with selected technical controls",
            response_text,
        )
        # Grounding guard: reject output that cites finding IDs or accounts absent from the input.
        known_ids = {str(f.get("FindingID")) for f in clean_payload.get("Findings", [])}
        cited_ids = set(re.findall(r"\b[A-Z]{3,4}-\d{2}\b", response_text))
        if cited_ids - known_ids:
            raise ValueError("Model output referenced finding IDs that are not in the scan data.")
        return response_text, f"Local Ollama LLM ({model})"


def main() -> int:
    parser = argparse.ArgumentParser(description="AD-Sentinel Local AI Executive Summarizer")
    parser.add_argument("--input", required=True, help="Path to Sentinel_Assessment_Latest.json")
    parser.add_argument("--output", required=True, help="Path to write Sentinel_AI_Summary.json")
    parser.add_argument("--endpoint", default="http://127.0.0.1:11434/api/generate")
    parser.add_argument("--model", default="llama3.2:3b")
    parser.add_argument("--timeout", type=int, default=25)
    parser.add_argument("--anonymize", action="store_true")
    args = parser.parse_args()

    in_path = Path(args.input)
    if not in_path.exists():
        print(f"[-] Input JSON not found: {in_path}", file=sys.stderr)
        return 1

    state_data = json.loads(in_path.read_text(encoding="utf-8-sig"))
    clean_payload = sanitize_findings_for_llm(state_data, anonymize=args.anonymize)

    try:
        summary_text, source_label = query_ollama(
            args.endpoint, args.model, clean_payload, args.timeout
        )
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        summary_text = build_deterministic_fallback(clean_payload)
        source_label = f"Deterministic Rule-Based Engine (Ollama unavailable: {type(exc).__name__})"

    out_obj = {
        "Generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "Source": source_label,
        "Anonymized": args.anonymize,
        "Summary": summary_text,
    }
    Path(args.output).write_text(json.dumps(out_obj, indent=2), encoding="utf-8")
    print(f"[+] Executive summary generated via: {source_label}")
    return 0


if __name__ == "__main__":
    sys.exit(main())