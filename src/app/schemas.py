"""Small, dependency-free validation for the application's JSON interfaces.

Every request body is checked against an explicit spec: unknown fields are rejected,
types are enforced, strings are trimmed and length-limited, and enumerations are closed.
"""
from __future__ import annotations

import datetime
from typing import Any

TASK_STATUSES = ["Open", "In progress", "Waiting", "Done"]
TASK_PRIORITIES = ["Urgent", "High", "Normal", "Low"]
FINDING_STATUSES = ["Open", "In review", "Accepted risk", "Resolved"]
CHECK_STATES = ["verified", "not_verified", "unknown"]
EVIDENCE_STATES = ["verified", "unverified", "missing", "conflict"]
AI_SUBJECTS = ["posture", "case", "finding", "identity"]
AI_FOCUS = ["summary", "verified", "unknown", "next_steps", "risk"]
SEVERITIES = ["Critical", "High", "Medium", "Low"]


class ValidationError(ValueError):
    """Raised with a field -> message map when a payload does not match its spec."""

    def __init__(self, errors: dict[str, str]) -> None:
        super().__init__("; ".join(f"{k}: {v}" for k, v in errors.items()))
        self.errors = errors


def _check_date(value: str) -> bool:
    try:
        datetime.date.fromisoformat(value)
        return True
    except ValueError:
        return False


def validate(payload: Any, spec: dict[str, dict[str, Any]], partial: bool = False) -> dict[str, Any]:
    """Validate ``payload`` against ``spec`` and return a cleaned copy.

    ``partial=True`` is used for updates: required fields may be absent, but at least
    one known field must be present.
    """
    if not isinstance(payload, dict):
        raise ValidationError({"_body": "Expected a JSON object."})
    errors: dict[str, str] = {}
    clean: dict[str, Any] = {}

    for key in payload:
        if key not in spec:
            errors[key] = "Unknown field."

    for field, rule in spec.items():
        if field not in payload:
            if rule.get("required") and not partial:
                errors[field] = "This field is required."
            continue
        value = payload[field]
        if value is None or (isinstance(value, str) and not value.strip() and rule.get("nullable")):
            if rule.get("nullable"):
                clean[field] = None
            else:
                errors[field] = "This field cannot be empty."
            continue
        kind = rule.get("type", "str")
        if kind == "str":
            if not isinstance(value, str):
                errors[field] = "Expected text."
                continue
            value = value.strip()
            if not value:
                errors[field] = "This field cannot be empty."
                continue
            if len(value) > rule.get("max", 500):
                errors[field] = f"Must be {rule.get('max', 500)} characters or fewer."
                continue
            if any(ord(ch) < 32 and ch not in "\n\t" for ch in value):
                errors[field] = "Contains control characters."
                continue
        elif kind == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                errors[field] = "Expected a whole number."
                continue
            if value < rule.get("min", 0) or value > rule.get("max", 2**31 - 1):
                errors[field] = "Out of range."
                continue
        elif kind == "bool":
            if not isinstance(value, bool):
                errors[field] = "Expected true or false."
                continue
        elif kind == "date":
            if not isinstance(value, str) or not _check_date(value.strip()):
                errors[field] = "Expected a date as YYYY-MM-DD."
                continue
            value = value.strip()
        choices = rule.get("choices")
        if choices is not None and value not in choices:
            errors[field] = "Must be one of: " + ", ".join(map(str, choices)) + "."
            continue
        clean[field] = value

    if partial and not clean and not errors:
        errors["_body"] = "No changes supplied."
    if errors:
        raise ValidationError(errors)
    return clean


TASK_CREATE = {
    "title": {"type": "str", "required": True, "max": 160},
    "detail": {"type": "str", "max": 2000, "nullable": True},
    "priority": {"type": "str", "choices": TASK_PRIORITIES},
    "assignee": {"type": "str", "max": 80, "nullable": True},
    "due_date": {"type": "date", "nullable": True},
    "finding_id": {"type": "int", "min": 1, "nullable": True},
    "identity_sam": {"type": "str", "max": 64, "nullable": True},
    "case_id": {"type": "int", "min": 1, "nullable": True},
}

TASK_UPDATE = {
    "title": {"type": "str", "max": 160},
    "detail": {"type": "str", "max": 2000, "nullable": True},
    "priority": {"type": "str", "choices": TASK_PRIORITIES},
    "status": {"type": "str", "choices": TASK_STATUSES},
    "assignee": {"type": "str", "max": 80, "nullable": True},
    "due_date": {"type": "date", "nullable": True},
}

COMMENT_CREATE = {"body": {"type": "str", "required": True, "max": 2000}}

FINDING_UPDATE = {
    "status": {"type": "str", "required": True, "choices": FINDING_STATUSES},
    "note": {"type": "str", "max": 500, "nullable": True},
}

CHECK_UPDATE = {
    "state": {"type": "str", "required": True, "choices": CHECK_STATES},
    "note": {"type": "str", "max": 500, "nullable": True},
}

AI_EXPLAIN = {
    "subject_type": {"type": "str", "required": True, "choices": AI_SUBJECTS},
    "subject_id": {"type": "str", "max": 64, "nullable": True},
    "question": {"type": "str", "max": 400, "nullable": True},
    "focus": {"type": "str", "choices": AI_FOCUS, "nullable": True},
    "use_model": {"type": "bool"},
}

LOGIN = {
    "username": {"type": "str", "required": True, "max": 64},
    "password": {"type": "str", "required": True, "max": 256},
}
