from __future__ import annotations

import re
from collections.abc import Iterable

import pandas as pd

COUNT_EVENT_TYPES_ATTR = "telemetry_lab.count_event_types"
DEFAULT_TIMESTAMP_COLUMN = "timestamp"
REQUIRED_EVENT_COLUMNS = ("event_type", "source", "target", "status")
REQUIRED_COLUMNS = (DEFAULT_TIMESTAMP_COLUMN, *REQUIRED_EVENT_COLUMNS)
RECOMMENDED_COLUMNS = ("user", "host", "ip", "severity")
OPTIONAL_COLUMNS = RECOMMENDED_COLUMNS + ("metadata",)

DEFAULT_ERROR_STATUSES = ("fail", "blocked", "error")
DEFAULT_HIGH_SEVERITY_LEVELS = ("high", "critical")


def validate_event_frame(
    events: pd.DataFrame,
    source: str | None = None,
    timestamp_col: str = DEFAULT_TIMESTAMP_COLUMN,
) -> None:
    if not isinstance(timestamp_col, str) or not timestamp_col.strip():
        raise ValueError("Timestamp column name must be a non-empty string.")
    timestamp_column = timestamp_col.strip()
    if timestamp_column in REQUIRED_EVENT_COLUMNS:
        raise ValueError(
            "Timestamp column must not reuse an event field name: "
            f"{timestamp_column}"
        )

    required_columns = (timestamp_column, *REQUIRED_EVENT_COLUMNS)
    location = f" in {source}" if source else ""
    missing = [column for column in required_columns if column not in events.columns]
    if missing:
        raise ValueError(
            f"Missing required event fields{location}: {', '.join(missing)}"
        )

    missing_values: list[str] = []
    for column in required_columns:
        values = events[column]
        missing_mask = values.isna()
        blank_mask = values.astype("string").str.strip().eq("").fillna(False)
        invalid_mask = missing_mask | blank_mask
        if invalid_mask.any():
            missing_values.append(f"{column} ({int(invalid_mask.sum())} row(s))")

    if missing_values:
        raise ValueError(
            f"Missing required event values{location}: {', '.join(missing_values)}"
        )


def ensure_optional_columns(events: pd.DataFrame) -> pd.DataFrame:
    normalized = events.copy()
    for column in OPTIONAL_COLUMNS:
        if column not in normalized.columns:
            normalized[column] = pd.NA
    return normalized


def event_count_column(event_type: str) -> str:
    token = re.sub(r"[^a-z0-9]+", "_", event_type.strip().lower()).strip("_")
    return f"{token or 'unknown'}_count"


def resolve_event_count_columns(event_types: Iterable[str]) -> dict[str, str]:
    """Keep the exact event identity behind each normalized count column."""
    owners = {"login_fail_count": "login_fail"}
    columns = {}
    for event_type in event_types:
        column = event_count_column(event_type)
        if column in {"event_count", "error_count", "high_severity_count"}:
            raise ValueError(
                f"Event type {event_type!r} conflicts with aggregate column {column!r}."
            )
        owner = owners.setdefault(column, event_type)
        if owner != event_type:
            raise ValueError(
                f"Event types {owner!r} and {event_type!r} share count column {column!r}."
            )
        columns[event_type] = column
    return columns
