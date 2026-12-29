from __future__ import annotations

from collections.abc import Iterable

import pandas as pd

from .schema import COUNT_EVENT_TYPES_ATTR, resolve_event_count_columns
from .windowing import WindowSlice


def compute_window_features(
    events: pd.DataFrame,
    windows: Iterable[WindowSlice],
    count_event_types: list[str] | tuple[str, ...] | None = None,
) -> pd.DataFrame:
    count_columns = resolve_event_count_columns(count_event_types or ())
    rows: list[dict[str, object]] = []

    for window in windows:
        window_events = events.iloc[window.start_index : window.end_index]
        event_count = len(window_events)
        error_count = int(window_events["is_error"].sum()) if event_count else 0
        high_severity_count = (
            int(window_events["is_high_severity"].sum()) if event_count else 0
        )

        row: dict[str, object] = {
            "window_start": window.start,
            "window_end": window.end,
            "event_count": event_count,
            "error_count": error_count,
            "error_rate": (error_count / event_count) if event_count else 0.0,
            "unique_sources": int(window_events["source"].nunique(dropna=True))
            if event_count
            else 0,
            "unique_targets": int(window_events["target"].nunique(dropna=True))
            if event_count
            else 0,
            "high_severity_count": high_severity_count,
        }

        if count_columns:
            event_types = window_events["event_type"]
            for event_type, column in count_columns.items():
                row[column] = int((event_types == event_type).sum()) if event_count else 0

        rows.append(row)

    features = pd.DataFrame(rows)
    # Retain identities for direct Python callers without changing CSV columns.
    features.attrs[COUNT_EVENT_TYPES_ATTR] = tuple(count_columns)
    return features
