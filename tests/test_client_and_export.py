"""G-36 내부 API 재시도 클라이언트 & 학습 데이터 내보내기 단위 테스트."""

from __future__ import annotations

import json
import logging
from datetime import date

import pytest

from ml_service.alert_client import FakeAlertClient, send_probability_with_retry
from ml_service.export_training_data import (
    export_records_to_jsonl,
    get_db_password,
    is_exportable_record,
)


# --- alert_client 테스트 ---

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
