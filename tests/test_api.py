"""G-36 POST /predict 계산 API 및 진입점 단위 테스트 (ADR-177 · ADR-178)."""

from __future__ import annotations

import logging
import math
import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ml_service.__main__ import ServiceConfig, main
from ml_service.api import create_app
from ml_service.scorer import LightGBMBundleScorer


class StubScorer:
    def __init__(self, value=None, exc=None):
        self.value = value
        self.exc = exc
        self.calls: list[tuple[str, str, str]] = []

    def predict_raw(self, method: str, path: str, query: str) -> float:
        self.calls.append((method, path, query))
        if self.exc is not None:
            raise self.exc
        return self.value


SAMPLE_ALERT_MESSAGE = {
    "detection_id": "a" * 64,
    "rule_id": "R-006",
    "engine": "simple",
    "source_type": "aws_waf",
    "priority": "P1",
    "group": {"src_ip": "203.0.113.10"},
    "matched_rules": [{"rule_id": "R-006", "priority": "P1", "group": "src_ip"}],
    "occurred_at": "2026-12-20T09:00:00Z",
    "detected_at": "2026-12-20T09:00:01Z",
    "response": "block_ip",
    "http_method": "GET",
    "url_path": "/rest/products/search",
    "url_query": "q=' OR 1=1--",
}


def test_health_returns_200_ok():
    app = create_app(StubScorer(value=0.5))
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_predict_accepts_raw_alerts_new_json_and_preserves_precision():
    exact = 0.87654321987
    scorer = StubScorer(value=exact)
    client = TestClient(create_app(scorer))

    resp = client.post("/predict", json=SAMPLE_ALERT_MESSAGE)
    assert resp.status_code == 200
    assert resp.json() == {"probability": exact}
    assert scorer.calls == [("GET", "/rest/products/search", "q=' OR 1=1--")]


def test_predict_bad_requests_do_not_crash_service(caplog):
    """G36-T-002: 깨진 JSON · 계산 대상 아님 요청이 와도 서비스가 계속 살아 정상 건을 처리한다."""
    scorer = StubScorer(value=0.912345)
    client = TestClient(create_app(scorer))

    with caplog.at_level(logging.WARNING):
        # 1. 깨진 JSON -> 400
        r_bad_json = client.post(
            "/predict", content=b"{not-valid-json", headers={"Content-Type": "application/json"}
        )
        # 2. 비-UTF-8 -> 400
        r_bad_utf8 = client.post(
            "/predict", content=b"\xff\xfe", headers={"Content-Type": "application/json"}
        )
        # 3. JSON 배열 -> 400
        r_array = client.post("/predict", json=[1, 2, 3])
        # 4. 건수 규칙(threshold) -> 422
        r_threshold = client.post(
            "/predict", json={**SAMPLE_ALERT_MESSAGE, "engine": "threshold"}
        )
        # 5. CloudTrail 미지원 -> 422
        r_trail = client.post(
            "/predict", json={**SAMPLE_ALERT_MESSAGE, "source_type": "cloudtrail"}
        )
        # 6. 웹 3필드 모두 비어 있음 -> 422
        r_no_web = client.post(
            "/predict",
            json={
                "detection_id": "b" * 64,
                "engine": "simple",
                "source_type": "aws_waf",
            },
        )
        # 7. 정상 요청 -> 200
        r_ok = client.post("/predict", json=SAMPLE_ALERT_MESSAGE)

    assert r_bad_json.status_code == 400
    assert r_bad_utf8.status_code == 400
    assert r_array.status_code == 400
    assert r_threshold.status_code == 422
    assert r_trail.status_code == 422
    assert r_no_web.status_code == 422
    assert r_ok.status_code == 200
    assert r_ok.json() == {"probability": 0.912345}
    assert len(scorer.calls) == 1
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


@pytest.mark.parametrize(
    "body",
    [
        b"[" * 100_000,
        b'{"engine":"simple","n":' + b"9" * 5_000 + b"}",
    ],
    ids=["too-deep", "too-long-number"],
)
def test_predict_unreadable_json_returns_400_and_stays_alive(body, caplog):
    """G36-T-002: JSONDecodeError가 아닌 오류로 못 읽는 본문도 400과 Warn 로그로 넘긴다."""
    scorer = StubScorer(value=0.5)
    client = TestClient(create_app(scorer), raise_server_exceptions=False)

    with caplog.at_level(logging.WARNING, logger="ml_service.api"):
        r_bad = client.post("/predict", content=body)
    r_ok = client.post("/predict", json=SAMPLE_ALERT_MESSAGE)

    assert r_bad.status_code == 400
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)
    assert r_ok.status_code == 200
    assert len(scorer.calls) == 1


@pytest.mark.parametrize("bad_prob", [math.nan, math.inf, -math.inf, -0.01, 1.01, "0.5"])
def test_predict_returns_500_without_clipping_on_invalid_probability(bad_prob, caplog):
    client = TestClient(create_app(StubScorer(value=bad_prob)))
    with caplog.at_level(logging.WARNING):
        resp = client.post("/predict", json=SAMPLE_ALERT_MESSAGE)
    assert resp.status_code == 500
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


def test_predict_returns_500_on_scorer_exception_and_stays_alive(caplog):
    class FlakyScorer:
        def __init__(self):
            self.n = 0

        def predict_raw(self, method: str, path: str, query: str) -> float:
            self.n += 1
            if self.n == 1:
                raise RuntimeError("inference boom")
            return 0.654321

    client = TestClient(create_app(FlakyScorer()))
    with caplog.at_level(logging.WARNING):
        r1 = client.post("/predict", json=SAMPLE_ALERT_MESSAGE)
        r2 = client.post("/predict", json=SAMPLE_ALERT_MESSAGE)

    assert r1.status_code == 500
    assert r2.status_code == 200
    assert r2.json() == {"probability": 0.654321}


def test_service_config_defaults(monkeypatch):
    monkeypatch.delenv("MODEL_PATH", raising=False)
    monkeypatch.delenv("ML_HOST", raising=False)
    monkeypatch.delenv("ML_PORT", raising=False)
    cfg = ServiceConfig.from_env()
    assert cfg.host == "0.0.0.0"
    assert cfg.port == 8000
    assert cfg.model_path == "/app/models/model_bundle.joblib"


def test_main_check_mode_succeeds_without_model():
    assert main(["--check"]) == 0


def test_main_exits_nonzero_when_model_missing(monkeypatch, tmp_path):
    monkeypatch.setenv("MODEL_PATH", str(tmp_path / "does_not_exist.joblib"))
    # 기본값은 클래스 속성을 바꿔도 그대로라, 재시도 간격만 0으로 바꾼 설정을 돌려준다
    cfg = replace(ServiceConfig.from_env(), model_load_retry_delay_seconds=0.0)
    monkeypatch.setattr(ServiceConfig, "from_env", lambda: cfg)
    assert main([]) == 1


def _find_real_bundle() -> Path | None:
    env_path = os.environ.get("MODEL_BUNDLE_PATH")
    candidates = [
        Path(env_path) if env_path else None,
        Path("/models/lightgbm/outputs/model_bundle.joblib"),
    ]
    for c in candidates:
        if c is not None and c.exists():
            return c
    return None


REAL_BUNDLE = _find_real_bundle()


@pytest.mark.skipif(REAL_BUNDLE is None, reason="로컬 model_bundle.joblib 없음")
def test_predict_api_with_real_lightgbm_bundle(monkeypatch):
    monkeypatch.delitem(sys.modules, "common.features", raising=False)
    monkeypatch.delitem(sys.modules, "common", raising=False)

    scorer = LightGBMBundleScorer.from_file(REAL_BUNDLE, retry_delay_seconds=0)
    client = TestClient(create_app(scorer))

    r_normal = client.post(
        "/predict",
        json={
            **SAMPLE_ALERT_MESSAGE,
            "detection_id": "1" * 64,
            "http_method": "GET",
            "url_path": "/",
            "url_query": "",
        },
    )
    r_sqli = client.post("/predict", json=SAMPLE_ALERT_MESSAGE)

    assert r_normal.status_code == 200
    assert r_sqli.status_code == 200
    p_normal = r_normal.json()["probability"]
    p_sqli = r_sqli.json()["probability"]
    assert 0.0 <= p_normal <= 1.0
    assert 0.0 <= p_sqli <= 1.0
    assert p_sqli > p_normal
