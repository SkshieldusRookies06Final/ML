"""G-36 ML 정탐 확률 계산 모듈 (입력 방식 독립).

기준 명세: Document main e6d36ee (docs/spec/G-36_MLProbability.md)
- 모델: LightGBM (model_bundle.joblib = {"model": LGBMClassifier, "extractor": WafFeatureExtractor})
- 점수 보정(calibration) 안 함, 반올림 안 함(계산한 float 그대로 반환)
- NaN · 무한대 · 0 미만 · 1 초과는 자르지 않고 None(null) + Warn 로그
- 시작 시 모델 파일 읽기 실패: 2~3회(기본 3회) 재시도 후 Error 로그 + ModelLoadError
- 계산에 쓰는 값: http_method · url_path · url_query만 사용 (ADR-167, 본문·헤더·IP 미사용)
- 건수 규칙(engine != "simple")은 계산하지 않고 None
- CloudTrail 알림은 alerts.new에 요청 파라미터가 들어오기 전까지 None (ADR-168)
- 나중에 모델을 갈아 끼울 수 있게 ProbabilityScorer 프로토콜로 분리 (G36-T-001)
"""

from __future__ import annotations

import logging
import math
import sys
import time
import types
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

import pandas as pd

from ml_service import features as ml_features

logger = logging.getLogger(__name__)


class ModelLoadError(RuntimeError):
    """모델 파일을 재시도 후에도 읽지 못했을 때 발생."""


class ProbabilityScorer(Protocol):
    """모델 교체용 최소 인터페이스."""

    def predict_raw(self, method: str, path: str, query: str) -> float:
        """웹 요청 3필드로부터 원시 정탐 확률(float)을 계산."""
        ...


def _ensure_legacy_feature_module_alias() -> None:
    """기존 'common.features.WafFeatureExtractor'로 저장된 joblib 번들을 별도 common 폴더 없이 읽게 연결한다."""
    if "common.features" in sys.modules:
        return
    common_pkg = sys.modules.get("common")
    if common_pkg is None:
        common_pkg = types.ModuleType("common")
        common_pkg.__path__ = []  # type: ignore[attr-defined]
        sys.modules["common"] = common_pkg
    common_pkg.features = ml_features  # type: ignore[attr-defined]
    sys.modules["common.features"] = ml_features


def validate_probability(value: Any, *, detection_id: str | None = None) -> float | None:
    """확률 값이 유한한 0.0~1.0 실수인지 검사한다.

    반올림하거나 0~1로 자르지 않는다. 이상 값은 계산 실패로 보고 None + Warn 로그를 남긴다.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        logger.warning(
            "계산된 확률이 숫자가 아님 — null로 처리 (detection_id=%s, type=%s)",
            detection_id,
            type(value).__name__,
        )
        return None

    prob = float(value)
    if math.isnan(prob) or math.isinf(prob):
        logger.warning(
            "계산된 확률이 NaN/무한대 — null로 처리 (detection_id=%s, value=%r)",
            detection_id,
            prob,
        )
        return None

    if prob < 0.0 or prob > 1.0:
        logger.warning(
            "계산된 확률이 0~1 범위 초과 — 자르지 않고 null로 처리 (detection_id=%s, value=%r)",
            detection_id,
            prob,
        )
        return None

    return prob


def load_bundle_with_retry(
    bundle_path: str | Path,
    *,
    max_attempts: int = 3,
    retry_delay_seconds: float = 1.0,
    loader: Callable[[Path], Any] | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """모델 번들 파일을 max_attempts번까지 다시 읽어 본다.

    모두 실패하면 ERROR 로그를 남기고 ModelLoadError를 던진다(호출 측은 종료하고 오프셋을 넘기지 않는다).
    """
    if max_attempts < 1:
        raise ValueError("max_attempts는 1 이상이어야 합니다.")

    path = Path(bundle_path)
    if loader is None:
        import joblib

        _ensure_legacy_feature_module_alias()
        loader = joblib.load

    last_error: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            bundle = loader(path)
            if not isinstance(bundle, dict) or "model" not in bundle or "extractor" not in bundle:
                raise ValueError("model_bundle에 'model' 또는 'extractor' 키가 없습니다.")
            logger.info("모델 파일 읽기 성공 (path=%s, attempt=%d/%d)", path, attempt, max_attempts)
            return bundle
        except Exception as exc:  # noqa: BLE001
            last_error = exc
            if attempt < max_attempts:
                logger.warning(
                    "모델 파일 읽기 실패 — 재시도 예정 (path=%s, attempt=%d/%d, error=%s)",
                    path,
                    attempt,
                    max_attempts,
                    exc,
                )
                if retry_delay_seconds > 0:
                    sleep_fn(retry_delay_seconds)
            else:
                logger.error(
                    "모델 파일 읽기 최종 실패 — 서비스를 종료해야 함 (path=%s, attempts=%d, error=%s)",
                    path,
                    max_attempts,
                    exc,
                )

    raise ModelLoadError(f"모델 파일 읽기 실패 ({max_attempts}회 시도): {path}") from last_error


def should_score_alert(alert: Mapping[str, Any]) -> bool:
    """이 알림에 대해 ML 정탐 확률을 계산해야 하는지 판정한다."""
    if not isinstance(alert, Mapping):
        return False

    # 한 건 규칙(simple)만 계산. 건수 규칙(threshold)은 늘 빈 값.
    if alert.get("engine") != "simple":
        return False

    # CloudTrail은 alerts.new에 event_name · 요청 파라미터가 들어오기 전까지 비워 둠 (ADR-168)
    if alert.get("source_type") == "cloudtrail":
        return False

    method, path, query = extract_web_request(alert)
    if not method and not path and not query:
        return False

    return True


def extract_web_request(alert: Mapping[str, Any]) -> tuple[str, str, str]:
    """알림 메시지에서 ADR-167 웹 요청 3필드만 꺼낸다 (본문·헤더·IP 무시)."""
    method = alert.get("http_method")
    path = alert.get("url_path")
    query = alert.get("url_query")
    return (
        method if isinstance(method, str) else "",
        path if isinstance(path, str) else "",
        query if isinstance(query, str) else "",
    )


class LightGBMBundleScorer:
    """저장된 LightGBM model_bundle.joblib을 사용하는 순수 ML 계산기 (하이브리드 규칙·보정 없음)."""

    def __init__(self, bundle: dict[str, Any]) -> None:
        self.model = bundle["model"]
        self.extractor = bundle["extractor"]

    @classmethod
    def from_file(
        cls,
        bundle_path: str | Path,
        *,
        common_parent_dir: str | Path | None = None,
        max_attempts: int = 3,
        retry_delay_seconds: float = 1.0,
    ) -> "LightGBMBundleScorer":
        """번들 파일을 재시도하며 읽는다.

        기존 'common.features.WafFeatureExtractor' 피클과 신규 'ml_service.features.WafFeatureExtractor' 피클을 모두 지원한다.
        """
        if common_parent_dir is not None:
            parent_str = str(Path(common_parent_dir).resolve())
            if parent_str not in sys.path:
                sys.path.insert(0, parent_str)

        bundle = load_bundle_with_retry(
            bundle_path,
            max_attempts=max_attempts,
            retry_delay_seconds=retry_delay_seconds,
        )
        return cls(bundle)

    def predict_raw(self, method: str, path: str, query: str) -> float:
        df = pd.DataFrame(
            [
                {
                    "method": method or "GET",
                    "uri": path or "",
                    "args": query or "",
                    "body": "",  # ADR-167: 요청 본문은 쓰지 않음
                }
            ]
        )
        x_feat = self.extractor.transform(df)
        prob = self.model.predict_proba(x_feat)[0, 1]
        return float(prob)


def score_alert(alert: Any, scorer: ProbabilityScorer) -> float | None:
    """알림 한 건의 정탐 확률을 계산한다.

    대상이 아니거나 계산 중 예외가 나면 None + Warn 로그를 남기고 서비스를 멈추지 않는다.
    """
    if not isinstance(alert, Mapping):
        logger.warning("알림 형식이 객체가 아님 — null로 처리 (type=%s)", type(alert).__name__)
        return None

    detection_id = alert.get("detection_id")
    det_id_str = str(detection_id) if detection_id is not None else None

    if not should_score_alert(alert):
        return None

    method, path, query = extract_web_request(alert)
    try:
        raw_prob = scorer.predict_raw(method, path, query)
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "정탐 확률 계산 실패 — null로 처리 후 다음 건 계속 (detection_id=%s, error=%s)",
            det_id_str,
            exc,
        )
        return None

    return validate_probability(raw_prob, detection_id=det_id_str)
