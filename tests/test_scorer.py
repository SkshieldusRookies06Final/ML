"""G-36 ML 정탐 확률 모듈 단위 테스트."""

from __future__ import annotations

import logging
import math
import os
import sys
from pathlib import Path

import joblib
import pandas as pd
import pytest
from lightgbm import LGBMClassifier

from ml_service.features import WafFeatureExtractor
from ml_service.scorer import (
    LightGBMBundleScorer,
    ModelLoadError,
    extract_web_request,
    load_bundle_with_retry,
    score_alert,
    should_score_alert,
    validate_probability,
)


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


# --- 1. 반올림 없음 & 0~1 범위 검사 ---

def test_validate_probability_preserves_full_precision():
    val = 0.8195123456789
    assert validate_probability(val) == val
    assert validate_probability(0.0) == 0.0
    assert validate_probability(1.0) == 1.0


@pytest.mark.parametrize(
    "bad_value",
    [math.nan, math.inf, -math.inf, -0.00001, 1.00001, True, False, "0.5", None],
)
def test_validate_probability_rejects_invalid_without_clipping(bad_value, caplog):
    with caplog.at_level(logging.WARNING):
        result = validate_probability(bad_value, detection_id="det-1")
    assert result is None
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


# --- 2. 모델 파일 로딩 재시도 & 종료 ---

def test_load_bundle_succeeds_after_transient_failures():
    attempts = {"n": 0}
    sleeps: list[float] = []

    def flaky_loader(_path):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise OSError("temporary mount delay")
        return {"model": "m", "extractor": "e"}

    bundle = load_bundle_with_retry(
        "dummy.joblib",
        max_attempts=3,
        retry_delay_seconds=0.5,
        loader=flaky_loader,
        sleep_fn=sleeps.append,
    )
    assert bundle == {"model": "m", "extractor": "e"}
    assert attempts["n"] == 3
    assert sleeps == [0.5, 0.5]


def test_load_bundle_fails_after_max_attempts_and_logs_error(caplog):
    attempts = {"n": 0}

    def broken_loader(_path):
        attempts["n"] += 1
        raise FileNotFoundError("missing model")

    with caplog.at_level(logging.ERROR):
        with pytest.raises(ModelLoadError):
            load_bundle_with_retry(
                "missing.joblib",
                max_attempts=3,
                retry_delay_seconds=0,
                loader=broken_loader,
            )
    assert attempts["n"] == 3
    assert any(rec.levelno == logging.ERROR for rec in caplog.records)


def test_load_bundle_rejects_missing_keys():
    with pytest.raises(ModelLoadError):
        load_bundle_with_retry(
            "bad.joblib",
            max_attempts=2,
            retry_delay_seconds=0,
            loader=lambda _p: {"model_only": True},
        )


# --- 3. 대상 필터링 & ADR-167 3필드만 사용 ---

def test_should_score_alert_rules():
    assert should_score_alert({"engine": "simple", "source_type": "aws_waf", "url_path": "/"}) is True
    # 건수 규칙은 늘 None
    assert should_score_alert({"engine": "threshold", "source_type": "aws_waf", "url_path": "/"}) is False
    # CloudTrail은 ADR-168 (요청 파라미터 추가 전 None)
    assert should_score_alert({"engine": "simple", "source_type": "cloudtrail", "url_path": "/"}) is False
    # 웹 요청 3필드가 모두 비어 있으면 None
    assert should_score_alert({"engine": "simple", "source_type": "aws_waf"}) is False


def test_extract_web_request_ignores_body_headers_and_ip():
    alert = {
        "http_method": "POST",
        "url_path": "/rest/user/login",
        "url_query": "x=1",
        "body": "secret-body",
        "http_headers": "authorization: Bearer secret",
        "src_ip": "198.51.100.1",
    }
    assert extract_web_request(alert) == ("POST", "/rest/user/login", "x=1")


# --- 4. 전체 score_alert 흐름 ---

def test_score_alert_skips_threshold_without_calling_model():
    scorer = StubScorer(value=0.9)
    res = score_alert({"detection_id": "d1", "engine": "threshold", "url_path": "/"}, scorer)
    assert res is None
    assert scorer.calls == []


def test_score_alert_handles_scorer_exception(caplog):
    scorer = StubScorer(exc=RuntimeError("boom"))
    with caplog.at_level(logging.WARNING):
        res = score_alert({"detection_id": "d2", "engine": "simple", "source_type": "aws_waf", "url_path": "/a"}, scorer)
    assert res is None
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


def test_score_alert_handles_non_dict_input(caplog):
    scorer = StubScorer(value=0.5)
    with caplog.at_level(logging.WARNING):
        assert score_alert("not-a-dict", scorer) is None
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


# --- 5. ml_service.features 피클 저장·로딩 왕복 테스트 (CI 독립 실행) ---

def test_roundtrip_ml_service_features_bundle(tmp_path):
    rows = [
        {"method": "GET", "uri": "/home", "args": "page=1"},
        {"method": "GET", "uri": "/products", "args": "q=apple"},
        {"method": "GET", "uri": "/about", "args": ""},
        {"method": "POST", "uri": "/cart", "args": "id=3"},
        {"method": "GET", "uri": "/search", "args": "q=1' OR 1=1--"},
        {"method": "GET", "uri": "/search", "args": "q=<script>alert(1)</script>"},
        {"method": "GET", "uri": "/../../etc/passwd", "args": ""},
        {"method": "GET", "uri": "/search", "args": "q=UNION SELECT 1,2,3--"},
    ] * 3
    labels = [0, 0, 0, 0, 1, 1, 1, 1] * 3

    extractor = WafFeatureExtractor(max_tfidf_features=200)
    extractor.vectorizer.set_params(min_df=1)
    x_train = extractor.fit_transform(pd.DataFrame(rows))
    model = LGBMClassifier(n_estimators=10, min_child_samples=2, random_state=42, verbose=-1)
    model.fit(x_train, labels)

    bundle_path = tmp_path / "model_bundle.joblib"
    joblib.dump({"model": model, "extractor": extractor}, bundle_path)

    scorer = LightGBMBundleScorer.from_file(bundle_path, retry_delay_seconds=0)
    prob = score_alert(
        {
            "detection_id": "rt-1",
            "engine": "simple",
            "source_type": "aws_waf",
            "http_method": "GET",
            "url_path": "/search",
            "url_query": "q=1' OR 1=1--",
        },
        scorer,
    )
    assert prob is not None and 0.0 <= prob <= 1.0


# --- 6. 실제 LightGBM 모델 번들 스모크 테스트 (별도 common 폴더 없이 호환 로딩 검증) ---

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
def test_real_lightgbm_bundle_loads_without_common_parent_dir(monkeypatch):
    # common.features 별도 경로 없이 ml_service.features 호환 별칭만으로 실제 번들을 읽는지 확인
    monkeypatch.delitem(sys.modules, "common.features", raising=False)
    monkeypatch.delitem(sys.modules, "common", raising=False)

    scorer = LightGBMBundleScorer.from_file(REAL_BUNDLE, retry_delay_seconds=0)
    normal_prob = score_alert(
        {
            "detection_id": "normal-1",
            "engine": "simple",
            "source_type": "aws_waf",
            "http_method": "GET",
            "url_path": "/",
            "url_query": "",
        },
        scorer,
    )
    sqli_prob = score_alert(
        {
            "detection_id": "sqli-1",
            "engine": "simple",
            "source_type": "aws_waf",
            "http_method": "GET",
            "url_path": "/rest/products/search",
            "url_query": "q=' OR 1=1--",
        },
        scorer,
    )
    assert normal_prob is not None and 0.0 <= normal_prob <= 1.0
    assert sqli_prob is not None and 0.0 <= sqli_prob <= 1.0
    assert sqli_prob > normal_prob
