"""ML 정탐 확률 서비스 진입점 (G-36 · ADR-177 · ADR-178).

환경변수:
- MODEL_PATH: model_bundle.joblib 경로 (기본 /app/models/model_bundle.joblib)
- ML_HOST: 바인딩 호스트 (기본 0.0.0.0)
- ML_PORT: 바인딩 포트 (기본 8000 — 클러스터 주소 http://ml-service:8000)
- LOG_LEVEL: 로그 레벨 (기본 INFO)
"""

from __future__ import annotations

import argparse
import logging
import os
from dataclasses import dataclass

from ml_service.api import create_app
from ml_service.scorer import LightGBMBundleScorer, ModelLoadError

logger = logging.getLogger(__name__)

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8000


@dataclass(frozen=True)
class ServiceConfig:
    model_path: str
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    log_level: str = "INFO"
    model_load_max_attempts: int = 3
    model_load_retry_delay_seconds: float = 1.0

    @classmethod
    def from_env(cls) -> "ServiceConfig":
        return cls(
            model_path=os.environ.get("MODEL_PATH", "/app/models/model_bundle.joblib"),
            host=os.environ.get("ML_HOST", DEFAULT_HOST),
            port=int(os.environ.get("ML_PORT", str(DEFAULT_PORT))),
            log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="G-36 ML 정탐 확률 계산 API 서비스")
    parser.add_argument(
        "--check",
        action="store_true",
        help="모델을 읽지 않고 설정과 패키지 로딩만 확인하고 종료한다.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = ServiceConfig.from_env()
    logging.basicConfig(
        level=cfg.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )

    if args.check:
        print(
            f"ml-service config ok (listen={cfg.host}:{cfg.port}, "
            f"endpoint=POST /predict, model={cfg.model_path})"
        )
        return 0

    # 시작 시 모델 읽기 실패 시 3회 재시도 후 Error 로그 + 종료 (서버 포트를 열지 않는다)
    try:
        scorer = LightGBMBundleScorer.from_file(
            cfg.model_path,
            max_attempts=cfg.model_load_max_attempts,
            retry_delay_seconds=cfg.model_load_retry_delay_seconds,
        )
    except ModelLoadError:
        return 1

    import uvicorn

    app = create_app(scorer)
    logger.info(
        "ML 정탐 확률 계산 API 시작 (listen=%s:%d, endpoint=POST /predict)",
        cfg.host,
        cfg.port,
    )
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        log_level=cfg.log_level.lower(),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
