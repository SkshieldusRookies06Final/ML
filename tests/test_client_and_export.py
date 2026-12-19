"""G-36 내부 API 클라이언트(Fake · HttpAlertClient) & 학습 데이터 내보내기 단위 테스트."""

from __future__ import annotations

import json
import logging
import threading
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from ml_service.alert_client import (
    FakeAlertClient,
    HttpAlertClient,
    RowNotFoundError,
    send_probability_with_retry,
)
from ml_service.export_training_data import (
    export_from_database,
    export_records_to_jsonl,
    fetch_export_rows,
    get_db_password,
    is_exportable_record,
    main as export_main,
)


# --- alert_client 테스트 (FakeAlertClient) ---

def test_send_probability_succeeds_immediately():
    client = FakeAlertClient()
    sleeps: list[float] = []
    ok = send_probability_with_retry(client, "det-1", 0.8195123, sleep_fn=sleeps.append)
    assert ok is True
    assert client.saved["det-1"] == 0.8195123
    assert client.calls["det-1"] == 1
    assert sleeps == []


def test_send_probability_retries_until_row_exists():
    client = FakeAlertClient(missing_before_success={"det-2": 3})
    sleeps: list[float] = []
    ok = send_probability_with_retry(
        client, "det-2", 0.42, retry_max=10, retry_interval_seconds=1.0, sleep_fn=sleeps.append
    )
    assert ok is True
    assert client.saved["det-2"] == 0.42
    assert client.calls["det-2"] == 4
    assert sleeps == [1.0, 1.0, 1.0]


def test_send_probability_gives_up_and_warns_after_retry_max(caplog):
    client = FakeAlertClient(missing_before_success={"det-3": 99})
    sleeps: list[float] = []
    with caplog.at_level(logging.WARNING):
        ok = send_probability_with_retry(
            client, "det-3", 0.5, retry_max=10, retry_interval_seconds=1.0, sleep_fn=sleeps.append
        )
    assert ok is False
    assert "det-3" not in client.saved
    assert client.calls["det-3"] == 11  # 최초 1회 + 재시도 10회
    assert len(sleeps) == 10
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


def test_send_probability_handles_unexpected_network_error(caplog):
    class BrokenClient:
        def save_probability(self, detection_id, ml_probability):
            raise ConnectionError("connection refused")

    with caplog.at_level(logging.WARNING):
        ok = send_probability_with_retry(BrokenClient(), "det-4", 0.7, retry_max=10)
    assert ok is False
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


# --- HttpAlertClient 테스트 (로컬 HTTP 목 서버) ---

@pytest.fixture
def mock_alert_http_server():
    state = {
        "requests": [],
        "responses": [],  # [(status_code, body_dict), ...]
    }

    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b""
            state["requests"].append(
                {
                    "method": self.command,
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": json.loads(raw.decode("utf-8")) if raw else None,
                }
            )
            status, body = state["responses"].pop(0) if state["responses"] else (200, {"ok": True})
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode("utf-8"))

        do_PATCH = _handle
        do_PUT = _handle
        do_POST = _handle

        def log_message(self, _format, *_args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}", state
    server.shutdown()
    server.server_close()


def test_http_alert_client_sends_patch_and_retries_on_404(mock_alert_http_server):
    base_url, state = mock_alert_http_server
    state["responses"] = [(404, {"error": "not found"}), (404, {"error": "not found"}), (200, {"ok": True})]

    client = HttpAlertClient(base_url, auth_token="test-token")
    sleeps: list[float] = []
    ok = send_probability_with_retry(
        client, "det-http-1", 0.87654321, retry_max=5, retry_interval_seconds=0.5, sleep_fn=sleeps.append
    )
    assert ok is True
    assert sleeps == [0.5, 0.5]
    assert len(state["requests"]) == 3
    last = state["requests"][-1]
    assert last["method"] == "PATCH"
    assert last["path"] == "/internal/alerts/det-http-1/ml-probability"
    assert last["auth"] == "Bearer test-token"
    assert last["body"] == {"ml_probability": 0.87654321}


def test_http_alert_client_raises_on_500_without_retry(mock_alert_http_server, caplog):
    base_url, state = mock_alert_http_server
    state["responses"] = [(500, {"error": "db down"})]

    client = HttpAlertClient(base_url)
    with caplog.at_level(logging.WARNING):
        ok = send_probability_with_retry(client, "det-http-500", 0.5, retry_max=5, retry_interval_seconds=0)
    assert ok is False
    assert len(state["requests"]) == 1
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


def test_http_alert_client_404_raises_row_not_found(mock_alert_http_server):
    base_url, state = mock_alert_http_server
    state["responses"] = [(404, {"error": "missing"})]
    client = HttpAlertClient(base_url, path_template="/api/v1/alerts/{detection_id}", method="PUT")
    with pytest.raises(RowNotFoundError):
        client.save_probability("det-404", 0.3)
    assert state["requests"][0]["method"] == "PUT"
    assert state["requests"][0]["path"] == "/api/v1/alerts/det-404"


# --- export_training_data 테스트 ---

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
    parsed = [json.loads(l) for l in lines]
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
