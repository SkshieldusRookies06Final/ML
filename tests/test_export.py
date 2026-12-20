"""G-36 학습 데이터 내보내기 단위 테스트 (G36-T-004)."""

from __future__ import annotations

import json
from datetime import date, datetime, timezone

import pytest

from ml_service.export_training_data import (
    export_from_database,
    export_records_to_jsonl,
    fetch_export_rows,
    get_db_password,
    is_exportable_record,
    main as export_main,
)


def test_export_filters_benign_empty_eval_demo_and_threshold(tmp_path):
    rows = [
        # 포함: 일반 TP 판정 (purpose 없음)
        {
            "detection_id": "d1",
            "engine": "simple",
            "verdict": "TP",
            "http_method": "GET",
            "url_path": "/search",
            "url_query": 'q="a,b"',  # 쉼표·따옴표 포함
        },
        # 포함: 개발용(dev) 검증 데이터
        {
            "detection_id": "d2",
            "engine": "simple",
            "verdict": "FP",
            "ground_truth_purpose": "dev",
            "url_path": "/ok",
        },
        # 제외: BENIGN
        {"detection_id": "d3", "engine": "simple", "verdict": "BENIGN"},
        # 제외: 판정 비어 있음 (None / 빈 문자열)
        {"detection_id": "d4", "engine": "simple", "verdict": None},
        {"detection_id": "d5", "engine": "simple", "verdict": "   "},
        # 제외: 평가용(eval)
        {"detection_id": "d6", "engine": "simple", "verdict": "TP", "ground_truth_purpose": "eval"},
        # 제외: 시연용(demo)
        {"detection_id": "d7", "engine": "simple", "verdict": "TP", "ground_truth_purpose": "demo"},
        # 제외: 건수 규칙(threshold)
        {"detection_id": "d8", "engine": "threshold", "verdict": "TP"},
    ]
    out_path, kept, skipped = export_records_to_jsonl(rows, tmp_path, export_date=date(2026, 12, 18))
    assert out_path.name == "ml_export_20261218.jsonl"
    assert kept == 2
    assert skipped == 6

    lines = out_path.read_text(encoding="utf-8").strip().split("\n")
    parsed = [json.loads(line) for line in lines]
    assert [p["detection_id"] for p in parsed] == ["d1", "d2"]
    assert parsed[0]["url_query"] == 'q="a,b"'


def test_export_rejects_korean_eval_demo_and_accepts_dev():
    assert is_exportable_record({"engine": "simple", "verdict": "TP", "ground_truth_purpose": "개발용"}) is True
    assert is_exportable_record({"engine": "simple", "verdict": "TP", "ground_truth_purpose": "평가용"}) is False
    assert is_exportable_record({"engine": "simple", "verdict": "TP", "ground_truth_purpose": "시연용"}) is False


def test_get_db_password_requires_env(monkeypatch):
    monkeypatch.delenv("ML_EXPORT_DB_PASSWORD", raising=False)
    with pytest.raises(RuntimeError):
        get_db_password()
    monkeypatch.setenv("ML_EXPORT_DB_PASSWORD", "test-only-pw")
    assert get_db_password() == "test-only-pw"


def test_export_from_database_uses_cursor_columns_and_filters(tmp_path):
    class FakeCursor:
        def __init__(self):
            self.description = [
                ("detection_id",),
                ("source_type",),
                ("rule_id",),
                ("engine",),
                ("occurred_at",),
                ("verdict",),
                ("ground_truth_purpose",),
            ]
            self.executed_sql = None
            self.closed = False

        def execute(self, sql):
            self.executed_sql = sql

        def fetchall(self):
            ts = datetime(2026, 12, 19, 1, 0, 0, tzinfo=timezone.utc)
            return [
                ("db-1", "aws_waf", "R-006", "simple", ts, "TP", "dev"),
                ("db-2", "aws_waf", "R-006", "simple", ts, "TP", "eval"),
                ("db-3", "aws_waf", "R-006", "simple", ts, "BENIGN", None),
            ]

        def close(self):
            self.closed = True

    class FakeConn:
        def __init__(self):
            self.cur = FakeCursor()

        def cursor(self):
            return self.cur

    conn = FakeConn()
    assert len(fetch_export_rows(conn)) == 3
    assert conn.cur.closed is True

    out_path, kept, skipped = export_from_database(conn, tmp_path, export_date=date(2026, 12, 19))
    assert out_path.name == "ml_export_20261219.jsonl"
    assert kept == 1
    assert skipped == 2
    item = json.loads(out_path.read_text(encoding="utf-8").strip())
    assert item["detection_id"] == "db-1"
    assert item["occurred_at"] == "2026-12-19T01:00:00+00:00"


def test_export_cli_with_input_jsonl(tmp_path):
    src = tmp_path / "raw_rows.jsonl"
    src.write_text(
        json.dumps({"detection_id": "cli-1", "engine": "simple", "verdict": "TP", "url_path": "/a"})
        + "\n"
        + json.dumps({"detection_id": "cli-2", "engine": "simple", "verdict": "BENIGN", "url_path": "/b"})
        + "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    code = export_main(["--input-jsonl", str(src), "--output-dir", str(out_dir), "--date", "2026-12-19"])
    assert code == 0
    saved = out_dir / "ml_export_20261219.jsonl"
    assert saved.exists()
    rows = [json.loads(line) for line in saved.read_text(encoding="utf-8").splitlines()]
    assert [r["detection_id"] for r in rows] == ["cli-1"]
