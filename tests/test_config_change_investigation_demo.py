from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from telemetry_lab.config_change_investigation_demo import default_demo_root, run_demo
from telemetry_lab.config_change_investigation_demo.pipeline import (
    build_investigation_report,
    build_investigation_summary,
    build_investigations,
    evaluate_risky_config_changes,
    load_jsonl,
    load_yaml,
    normalize_config_changes,
    normalize_follow_on_events,
    normalize_policy_denials,
    parse_timestamp,
    validate_demo_config,
)


def _load_demo_inputs():
    demo_root = default_demo_root()
    config = load_yaml(demo_root / "config" / "investigation.yaml")
    config_changes = normalize_config_changes(
        load_jsonl(demo_root / "data" / "raw" / "config_changes.jsonl")
    )
    policy_denials = normalize_policy_denials(
        load_jsonl(demo_root / "data" / "raw" / "policy_denials.jsonl")
    )
    follow_on_events = normalize_follow_on_events(
        load_jsonl(demo_root / "data" / "raw" / "follow_on_events.jsonl")
    )
    return demo_root, config, config_changes, policy_denials, follow_on_events


def _load_json_file(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _copy_demo_root(tmp_path: Path) -> Path:
    source_root = default_demo_root()
    target_root = tmp_path / "demo-copy"
    shutil.copytree(source_root, target_root)
    return target_root


def test_fractional_changes_and_attached_evidence_follow_event_time() -> None:
    _, config, changes, denials, follow_on = _load_demo_inputs()

    def pair(record, field):
        return [
            {**record, field: "late", "timestamp": "2026-03-20T09:15:00.125Z"},
            {**record, field: "early", "timestamp": "2026-03-20T09:15:00Z"},
        ]

    ordered = normalize_config_changes(pair(changes[0], "change_id"))
    assert [c["change_id"] for c in ordered] == ["early", "late"]
    hits = evaluate_risky_config_changes(ordered, config["rules"])
    results = build_investigations(
        hits,
        normalize_policy_denials(pair(denials[0], "denial_id")),
        normalize_follow_on_events(pair(follow_on[0], "event_id")),
        correlation_minutes=5,
    )
    first, second = results
    assert first["triggering_change"]["change_id"] == "early"
    assert [d["denial_id"] for d in first["attached_policy_denials"]] == ["early", "late"]
    assert [e["event_id"] for e in first["attached_follow_on_events"]] == ["early", "late"]
    assert second["evidence_counts"] == {"policy_denials": 1, "follow_on_events": 1}


def test_normalize_config_changes_is_sorted_and_complete() -> None:
    _, _, config_changes, _, _ = _load_demo_inputs()

    assert [change["change_id"] for change in config_changes] == [
        "cfg-001",
        "cfg-002",
        "cfg-003",
        "cfg-004",
    ]
    assert config_changes[0]["target_system"] == "identity-proxy"
    assert config_changes[1]["config_key"] == "public_bind_cidr"


def test_evaluate_risky_config_changes_flags_expected_changes() -> None:
    _, config, config_changes, _, _ = _load_demo_inputs()
    hits = evaluate_risky_config_changes(config_changes, config["rules"])

    assert [hit["change_event"]["change_id"] for hit in hits] == [
        "cfg-001",
        "cfg-002",
        "cfg-004",
    ]
    assert [hit["severity"] for hit in hits] == ["critical", "high", "high"]


def test_parse_timestamp_treats_naive_values_as_utc() -> None:
    assert parse_timestamp("2026-03-20T09:15:00").isoformat() == (
        "2026-03-20T09:15:00+00:00"
    )


def test_build_investigations_uses_bounded_system_and_time_correlation() -> None:
    _, config, config_changes, policy_denials, follow_on_events = _load_demo_inputs()
    hits = evaluate_risky_config_changes(config_changes, config["rules"])
    investigations = build_investigations(
        hits,
        policy_denials,
        follow_on_events,
        correlation_minutes=int(config["correlation_minutes"]),
    )

    identity = next(item for item in investigations if item["investigation_id"] == "CCI-001")
    payments = next(item for item in investigations if item["investigation_id"] == "CCI-002")
    vault = next(item for item in investigations if item["investigation_id"] == "CCI-003")

    assert identity["evidence_counts"] == {"policy_denials": 2, "follow_on_events": 2}
    assert payments["evidence_counts"] == {"policy_denials": 1, "follow_on_events": 2}
    assert vault["evidence_counts"] == {"policy_denials": 0, "follow_on_events": 0}

    assert all(
        denial["target_system"] == "payments-api"
        for denial in payments["attached_policy_denials"]
    )
    assert all(
        event["event_id"] != "fo-005" for event in vault["attached_follow_on_events"]
    )


def test_bounded_reason_explicitly_reports_zero_evidence() -> None:
    demo_root, config, changes, _, _ = _load_demo_inputs()
    hits = evaluate_risky_config_changes(changes, config["rules"])
    hit = next(item for item in hits if item["investigation_id"] == "CCI-003")
    investigations = build_investigations([hit], [], [], correlation_minutes=15)
    investigation = investigations[0]
    expected_reason = (
        "No policy denials or follow-on events were attached for target_system "
        "'vault-gateway' within 15 minutes after the triggering change."
    )

    assert investigation["evidence_counts"] == {"policy_denials": 0, "follow_on_events": 0}
    assert investigation["severity"] == "high"
    assert investigation["bounded_correlation_reason"] == expected_reason
    summary = build_investigation_summary(investigations, correlation_minutes=15)
    assert summary[0]["bounded_correlation_reason"] == expected_reason
    report = build_investigation_report(changes, [hit], investigations, correlation_minutes=15)
    assert f"- Bounded correlation: {expected_reason}" in report
    assert "No nearby supporting evidence fell inside the bounded correlation window." in report
    assert "Attached evidence shares" not in report
    example = _load_json_file(
        demo_root.parents[1] / "docs/reviewer-pack-v0.6.0/bounded-case-no-evidence-example.json"
    )
    assert example["investigation"]["bounded_correlation_reason"] == expected_reason


@pytest.mark.parametrize(
    "with_denials,with_follow_on", [(True, False), (False, True), (True, True)]
)
def test_bounded_reason_preserves_nonempty_wording(
    with_denials: bool, with_follow_on: bool
) -> None:
    _, config, changes, denials, follow_on = _load_demo_inputs()
    hits = evaluate_risky_config_changes(changes, config["rules"])
    hit = next(item for item in hits if item["investigation_id"] == "CCI-001")
    investigation = build_investigations(
        [hit],
        denials if with_denials else [],
        follow_on if with_follow_on else [],
        correlation_minutes=15,
    )[0]

    assert investigation["bounded_correlation_reason"] == (
        "Attached evidence shares target_system 'identity-proxy' and falls within "
        "15 minutes after the triggering change."
    )


def test_build_investigations_includes_evidence_on_window_end_only() -> None:
    change_time = parse_timestamp("2026-03-20T09:00:00Z")
    rule_hits = [
        {
            "investigation_id": "CCI-999",
            "severity": "high",
            "rule_id": "cfg_test",
            "reason": "test rule",
            "change_event": {
                "change_id": "cfg-test",
                "timestamp": change_time,
                "actor": "operator",
                "target_system": "identity-proxy",
                "config_key": "test_key",
                "old_value": "safe",
                "new_value": "risky",
                "change_result": "success",
            },
        }
    ]
    policy_denials = [
        {
            "denial_id": "before",
            "timestamp": parse_timestamp("2026-03-20T08:59:59Z"),
            "actor": "operator",
            "target_system": "identity-proxy",
            "policy_name": "before",
            "decision": "deny",
            "reason": "too early",
        },
        {
            "denial_id": "on-end",
            "timestamp": parse_timestamp("2026-03-20T09:15:00Z"),
            "actor": "operator",
            "target_system": "identity-proxy",
            "policy_name": "boundary",
            "decision": "deny",
            "reason": "inside boundary",
        },
        {
            "denial_id": "after",
            "timestamp": parse_timestamp("2026-03-20T09:15:01Z"),
            "actor": "operator",
            "target_system": "identity-proxy",
            "policy_name": "after",
            "decision": "deny",
            "reason": "too late",
        },
    ]

    investigations = build_investigations(
        rule_hits,
        policy_denials,
        follow_on_events=[],
        correlation_minutes=15,
    )

    assert [item["denial_id"] for item in investigations[0]["attached_policy_denials"]] == [
        "on-end"
    ]


def test_build_investigations_rejects_non_positive_correlation_window() -> None:
    with pytest.raises(ValueError, match="correlation_minutes"):
        build_investigations([], [], [], correlation_minutes=0)


def test_validate_demo_config_reports_missing_input_path_key() -> None:
    _, config, _, _, _ = _load_demo_inputs()
    config["input_paths"].pop("policy_denials")

    with pytest.raises(ValueError, match="input_paths.policy_denials"):
        validate_demo_config(config)


def test_validate_demo_config_rejects_bad_correlation_window_type() -> None:
    _, config, _, _, _ = _load_demo_inputs()
    config["correlation_minutes"] = True

    with pytest.raises(ValueError, match="correlation_minutes"):
        validate_demo_config(config)


def test_validate_demo_config_rejects_missing_rules() -> None:
    _, config, _, _, _ = _load_demo_inputs()
    config["rules"] = []

    with pytest.raises(ValueError, match="rules"):
        validate_demo_config(config)


def test_run_demo_reports_config_errors_before_loading_inputs(tmp_path) -> None:
    demo_root = _copy_demo_root(tmp_path)
    config_path = demo_root / "config" / "investigation.yaml"
    config = load_yaml(config_path)
    config["input_paths"].pop("config_changes")
    config_path.write_text(
        yaml.safe_dump(config, sort_keys=False),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="input_paths.config_changes"):
        run_demo(demo_root=demo_root, artifacts_dir=tmp_path / "artifacts")


def test_run_demo_rejects_file_artifacts_dir(tmp_path) -> None:
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.write_text("not a directory\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Output directory path is not a directory"):
        run_demo(demo_root=default_demo_root(), artifacts_dir=artifacts_dir)


def test_run_demo_is_deterministic_and_matches_committed_artifacts(tmp_path) -> None:
    demo_root, _, _, _, _ = _load_demo_inputs()
    first_dir = tmp_path / "run-one"
    second_dir = tmp_path / "run-two"

    first_result = run_demo(demo_root=demo_root, artifacts_dir=first_dir)
    second_result = run_demo(demo_root=demo_root, artifacts_dir=second_dir)

    assert first_result["change_event_count"] == 4
    assert first_result["risky_change_count"] == 3
    assert first_result["investigation_count"] == 3
    assert second_result["investigation_count"] == first_result["investigation_count"]

    for name in (
        "change_events_normalized.json",
        "investigation_hits.json",
        "investigation_summary.json",
    ):
        expected = _load_json_file(demo_root / "artifacts" / name)
        first = _load_json_file(first_dir / name)
        second = _load_json_file(second_dir / name)
        assert first == expected
        assert second == expected

    expected_report = (
        demo_root / "artifacts" / "investigation_report.md"
    ).read_text(encoding="utf-8")
    assert (first_dir / "investigation_report.md").read_text(encoding="utf-8") == expected_report
    assert (second_dir / "investigation_report.md").read_text(encoding="utf-8") == expected_report
