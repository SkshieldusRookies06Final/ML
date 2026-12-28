"""G-36 ML 정탐 확률 계산 API 서버 (ADR-177 · ADR-178).

기준 명세: Document main 4f3a026 (docs/spec/G-36_MLProbability.md)
- 클러스터 안 계산 API는 `POST /predict` 하나다 (`http://ml-service:8000`).
- 요청 본문: 알림 서비스가 받은 `alerts.new` 메시지 JSON 원본 그대로 (`http_method` · `url_path` · `url_query` 포함).
- 성공 응답: `200` `{"probability": 0 이상 1 이하 실수}` (반올림·자르기 없음).
- 깨진 JSON/비객체: `400`, 계산 대상 아님(`threshold` · CloudTrail 미지원 · 웹 3필드 비어 있음): `422`.
- 추론 예외 · NaN · 무한대 · 0~1 범위 초과: `500` + Warn 로그, 서비스는 계속 유지.
- 상태 확인: `GET /health` -> `200` `{"status": "ok"}`.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Mapping

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ml_service.scorer import (
    ProbabilityScorer,
    extract_web_request,
    should_score_alert,
    validate_probability,
)

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 1024 * 1024  # 1 MiB


def create_app(scorer: ProbabilityScorer) -> FastAPI:
    """ProbabilityScorer를 주입받아 G-36 계산 API FastAPI 앱을 생성한다."""
    app = FastAPI(title="LogIn ML Probability Service", version="0.1.0")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/predict")
    async def predict(request: Request) -> JSONResponse:
        raw_body = await request.body()
        if not raw_body:
            logger.warning("빈 요청 본문 수신 — 400 반환")
            return JSONResponse(status_code=400, content={"detail": "empty request body"})
        if len(raw_body) > MAX_BODY_BYTES:
            logger.warning("요청 본문 크기 초과 (%d bytes) — 400 반환", len(raw_body))
            return JSONResponse(status_code=400, content={"detail": "request body too large"})

        try:
            text = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            logger.warning("UTF-8 디코딩 실패 — 400 반환 (error=%s)", exc)
            return JSONResponse(status_code=400, content={"detail": "invalid utf-8"})

        try:
            payload: Any = json.loads(text)
        except (ValueError, RecursionError) as exc:
            # JSONDecodeError(ValueError의 하위) 말고도 너무 긴 숫자는 ValueError,
            # 너무 깊은 중첩은 RecursionError가 난다. 모두 읽을 수 없는 본문으로 본다
            logger.warning("깨진 JSON 요청 — 400 반환 (error=%s)", exc)
            return JSONResponse(status_code=400, content={"detail": "invalid json"})

        if not isinstance(payload, Mapping):
            logger.warning(
                "JSON 루트가 객체가 아님 — 400 반환 (type=%s)",
                type(payload).__name__,
            )
            return JSONResponse(status_code=400, content={"detail": "json body must be an object"})

        detection_id = payload.get("detection_id")
        det_id_str = str(detection_id) if detection_id is not None else None

        if not should_score_alert(payload):
            logger.warning(
                "정탐 확률 계산 대상이 아닌 요청 — 422 반환 (detection_id=%s, engine=%r, source_type=%r)",
                det_id_str,
                payload.get("engine"),
                payload.get("source_type"),
            )
            return JSONResponse(
                status_code=422,
                content={"detail": "alert is not eligible for ml probability scoring"},
            )

        method, path, query = extract_web_request(payload)
        try:
            raw_prob = scorer.predict_raw(method, path, query)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "정탐 확률 계산 실패 — 500 반환 후 서비스 계속 (detection_id=%s, error=%s)",
                det_id_str,
                exc,
            )
            return JSONResponse(status_code=500, content={"detail": "prediction failed"})

        prob = validate_probability(raw_prob, detection_id=det_id_str)
        if prob is None:
            return JSONResponse(status_code=500, content={"detail": "invalid probability output"})

        return JSONResponse(status_code=200, content={"probability": prob})

    return app
