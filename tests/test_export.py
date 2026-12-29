"""G-36 학습 데이터 내보내기 단위 테스트 (G36-T-004)."""

from __future__ import annotations

import json
from datetime import date, datetime, timezone

import pytest

from ml_service.export_training_data import (
    detection_id_for,
    exclusion_reason,
    export_records_to_jsonl,
    fetch_rows,
    get_db_password,
    main as export_main,
    mask_url_query,
)

IP = "203.0.113.7"


def make_alert(event_id="e-1", **changes):
    alert = {
        "detection_id": detection_id_for(event_id, ["R-006"]),
        "source_type": "aws_waf",
        "rule_id": "R-006",
        "engine": "simple",
        "matched_rules": [{"rule_id": "R-006", "priority": "P2", "group": {"src_ip": IP}}],
        "occurred_at": "2026-12-28T01:05:00Z",
        "verdict": "TRUE_POSITIVE",
    }
    return {**alert, **changes}


def make_line(purpose="dev", **changes):
    line = {
        "started_at": "2026-12-28T01:00:00Z",
        "ended_at": "2026-12-28T01:10:00Z",
        "purpose": purpose,
        "target": IP,
        "expected_rules": ["R-006", "R-007"],
        "is_late": False,
    }
    return {**line, **changes}


@pytest.mark.parametrize("verdict", ["TRUE_POSITIVE", "FALSE_POSITIVE"])
def test_dev_alert_with_verdict_is_exported(verdict):
    assert exclusion_reason(make_alert(verdict=verdict), [make_line()]) is None


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"verdict": "BENIGN"}, "정상 행위"),
        ({"verdict": None}, "판정 없음"),
        ({"verdict": ""}, "판정 없음"),
        ({"verdict": "TP"}, "모르는 판정 값"),
        ({"engine": "threshold"}, "건수 규칙"),
    ],
)
def test_alert_not_for_training_is_excluded(changes, reason):
    # 개발용 줄에 맞아도 빠져야 한다.
    assert exclusion_reason(make_alert(**changes), [make_line()]) == reason


@pytest.mark.parametrize("purpose", ["eval", "demo"])
def test_eval_and_demo_alerts_are_excluded(purpose):
    assert exclusion_reason(make_alert(), [make_line(purpose)]) == "평가용 · 시연용"
    # 개발용 줄과 겹치거나 늦게 적은 줄이어도 학습에 섞이지 않는다.
    assert exclusion_reason(make_alert(), [make_line(), make_line(purpose)]) == "평가용 · 시연용"
    assert exclusion_reason(make_alert(), [make_line(), make_line(purpose, is_late=True)]) == "평가용 · 시연용"


@pytest.mark.parametrize(
    "lines",
    [
        [],
        [make_line(expected_rules=["R-007"])],
        [make_line(target="203.0.113.8")],
        [make_line(is_late=True)],
    ],
)
def test_alert_without_usable_dev_line_is_excluded(lines):
    assert exclusion_reason(make_alert(), lines) == "맞는 개발용 줄 없음"


@pytest.mark.parametrize(
    ("occurred_at", "exported"),
    [
        ("2026-12-28T00:58:59Z", False),
        ("2026-12-28T00:59:00Z", True),
        ("2026-12-28T01:11:00Z", True),
        ("2026-12-28T01:11:01Z", False),
        ("2026-12-28T10:05:00+09:00", True),  # 한국 시각으로 적어도 같은 시각이면 맞는다
    ],
)
def test_time_is_matched_with_60_second_margin(occurred_at, exported):
    reason = exclusion_reason(make_alert(occurred_at=occurred_at), [make_line()])
    assert (reason is None) is exported


def test_time_without_timezone_is_rejected():
    with pytest.raises(ValueError):
        exclusion_reason(make_alert(occurred_at="2026-12-28T01:05:00"), [make_line()])


def test_rule_and_target_must_match_in_same_item():
    matched = [
        {"rule_id": "R-001", "priority": "P1", "group": {"cloud_account": "111122223333"}},
        {"rule_id": "R-006", "priority": "P2", "group": {"src_ip": IP}},
    ]
    alert = make_alert(rule_id="R-001", matched_rules=matched)
    # 대표 규칙이 아니어도 맞는다.
    assert exclusion_reason(alert, [make_line()]) is None
    # 규칙은 첫 항목, 대상은 둘째 항목에서 맞으면 맞는 것이 아니다.
    assert exclusion_reason(alert, [make_line(expected_rules=["R-001"])]) == "맞는 개발용 줄 없음"


def test_detection_id_follows_alert_spec():
    # 탐지 엔진(G-06) 시험과 같은 입력: sha256("e-4|R-000,R-002")
    expected = "af5aaa06cccbba09f5801168e7908b5d408f051e3dd8a6651650996d9281c621"
    assert detection_id_for("e-4", ["R-002", "R-000"]) == expected


def test_export_fills_request_from_source_event(tmp_path):
    alerts = [
        make_alert("e-1"),
        make_alert("e-2", verdict="FALSE_POSITIVE"),
        make_alert("e-지워짐"),
        make_alert("e-3", verdict="BENIGN"),
    ]
    events = [
        {"event_id": "e-1", "http_method": "GET", "url_path": "/search", "url_query": 'q="a,b"', "src_ip": IP},
        {"event_id": "e-2", "http_method": "POST", "url_path": "/ok", "url_query": None, "src_ip": IP},
        {"event_id": "e-3", "http_method": "GET", "url_path": "/b", "url_query": None, "src_ip": IP},
        {"event_id": "e-9", "http_method": "GET", "url_path": "/x", "url_query": None, "src_ip": IP},
    ]
    out_path, kept, skipped = export_records_to_jsonl(
        alerts, [make_line()], tmp_path, events=events, export_date=date(2026, 12, 28)
    )

    assert out_path.name == "ml_export_20261228.jsonl"
    assert kept == 2
    assert skipped == {"정상 행위": 1, "원본 이벤트 없음": 1}
    text = out_path.read_text(encoding="utf-8")
    items = [json.loads(line) for line in text.splitlines()]
    assert [(i["verdict"], i["http_method"], i["url_path"], i["url_query"]) for i in items] == [
        ("TRUE_POSITIVE", "GET", "/search", 'q="a,b"'),
        ("FALSE_POSITIVE", "POST", "/ok", None),
    ]
    assert IP not in text  # 출발지 주소는 학습 파일에 남기지 않는다


@pytest.mark.parametrize(
    ("query", "masked"),
    [
        # 첫 줄은 탐지 엔진(G-06) DetectEmitSpec과 같은 입력과 결과다
        ("q=apple&password=s3cret&Access-Token=abc&email=a@b.c&page=2",
         "q=apple&password=***&Access-Token=***&email=***&page=2"),
        ("passwd=1&pwd=1&token=1&refresh_token=1", "passwd=***&pwd=***&token=***&refresh_token=***"),
        ("api_key=1&secret=1&session=1&session_id=1", "api_key=***&secret=***&session=***&session_id=***"),
        ("?pwd=a=b&&x", "?pwd=***&&x"),
        ("tokens=1&token&=1&pass%77ord=1", "tokens=1&token&=1&pass%77ord=1"),
        ("password=***", "password=***"),
    ],
)
def test_mask_url_query_matches_detect_engine(query, masked):
    assert mask_url_query(query) == masked


def test_export_masks_sensitive_query_values(tmp_path):
    events = [{"event_id": "e-1", "http_method": "GET", "url_path": "/login", "url_query": "id=1&password=s3cret"}]
    out_path, kept, _ = export_records_to_jsonl([make_alert("e-1")], [make_line()], tmp_path, events=events)

    assert kept == 1
    text = out_path.read_text(encoding="utf-8")
    assert json.loads(text)["url_query"] == "id=1&password=***"
    assert "s3cret" not in text


def test_get_db_password_requires_env(monkeypatch):
    monkeypatch.delenv("ML_EXPORT_DB_PASSWORD", raising=False)
    with pytest.raises(RuntimeError):
        get_db_password()
    monkeypatch.setenv("ML_EXPORT_DB_PASSWORD", "test-only-pw")
    assert get_db_password() == "test-only-pw"


def test_fetch_rows_uses_cursor_columns_and_closes():
    moment = datetime(2026, 12, 28, 1, 5, tzinfo=timezone.utc)

    class FakeCursor:
        description = [("detection_id",), ("occurred_at",)]
        closed = False

        def execute(self, sql):
            self.sql = sql

        def fetchall(self):
            return [("db-1", moment)]

        def close(self):
            self.closed = True

    class FakeConnection:
        cur = FakeCursor()

        def cursor(self):
            return self.cur

    conn = FakeConnection()
    assert fetch_rows(conn, "SELECT 1") == [{"detection_id": "db-1", "occurred_at": moment}]
    assert conn.cur.sql == "SELECT 1"
    assert conn.cur.closed is True


def test_export_cli_with_files(tmp_path, capsys):
    def write(name, rows):
        path = tmp_path / name
        path.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8-sig")
        return str(path)

    alerts = write("alerts.jsonl", [make_alert("e-1"), make_alert("e-2", occurred_at="2026-12-28T03:05:00Z")])
    eval_line = make_line("eval", started_at="2026-12-28T03:00:00Z", ended_at="2026-12-28T03:10:00Z")
    lines = write("gt.jsonl", [make_line(), eval_line])
    out_dir = tmp_path / "out"

    code = export_main(
        ["--alerts-jsonl", alerts, "--ground-truth-jsonl", lines, "--output-dir", str(out_dir), "--date", "2026-12-28"]
    )

    assert code == 0
    saved = (out_dir / "ml_export_20261228.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["detection_id"] for line in saved] == [detection_id_for("e-1", ["R-006"])]
    assert "평가용 · 시연용: 1건" in capsys.readouterr().out


def test_export_cli_requires_both_files(tmp_path):
    with pytest.raises(SystemExit):
        export_main(["--alerts-jsonl", "alerts.jsonl", "--output-dir", str(tmp_path)])
