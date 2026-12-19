"""ML 정탐 확률 서비스 진입점 (G-36).

환경변수:
- MODEL_PATH: model_bundle.joblib 경로 (기본 /app/models/model_bundle.joblib)
- KAFKA_BOOTSTRAP_SERVERS: Kafka 브로커 주소 (기본 localhost:9092)
- KAFKA_TOPIC: 읽을 알림 토픽 (기본 alerts.new)
- KAFKA_GROUP_ID: 소비자 그룹 이름 (기본 ml-probability)
- ALERT_API_BASE_URL: 알림 서비스 내부 API 기본 주소 (기본 http://localhost:8000)
- ALERT_API_PATH_TEMPLATE: 저장 경로 템플릿 (기본 /internal/alerts/{detection_id}/ml-probability)
- ALERT_API_METHOD: HTTP 메서드 (기본 PATCH)
- ALERT_API_TOKEN: 내부 API 인증 토큰 (선택)
- ML_ROW_RETRY_MAX: 행 없음 재시도 횟수 (기본 10)
- ML_ROW_RETRY_INTERVAL_SECONDS: 행 없음 재시도 간격 초 (기본 1.0)
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import threading
from dataclasses import dataclass

from ml_service.alert_client import (
    DEFAULT_HTTP_METHOD,
    DEFAULT_PATH_TEMPLATE,
    HttpAlertClient,
)
from ml_service.scorer import LightGBMBundleScorer, ModelLoadError
from ml_service.worker import (
    DEFAULT_GROUP_ID,
    DEFAULT_TOPIC,
    create_kafka_consumer,
    run_consumer_loop,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ServiceConfig:
    model_path: str
    kafka_bootstrap_servers: str
    kafka_topic: str
    kafka_group_id: str
    alert_api_base_url: str
    alert_api_path_template: str
    alert_api_method: str
    alert_api_token: str | None
    row_retry_max: int
    row_retry_interval_seconds: float
    model_load_max_attempts: int = 3
    model_load_retry_delay_seconds: float = 1.0

    @classmethod
    def from_env(cls) -> "ServiceConfig":
        return cls(
            model_path=os.environ.get("MODEL_PATH", "/app/models/model_bundle.joblib"),
            kafka_bootstrap_servers=os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"),
            kafka_topic=os.environ.get("KAFKA_TOPIC", DEFAULT_TOPIC),
            kafka_group_id=os.environ.get("KAFKA_GROUP_ID", DEFAULT_GROUP_ID),
            alert_api_base_url=os.environ.get("ALERT_API_BASE_URL", "http://localhost:8000"),
            alert_api_path_template=os.environ.get("ALERT_API_PATH_TEMPLATE", DEFAULT_PATH_TEMPLATE),
            alert_api_method=os.environ.get("ALERT_API_METHOD", DEFAULT_HTTP_METHOD),
            alert_api_token=os.environ.get("ALERT_API_TOKEN") or None,
            row_retry_max=int(os.environ.get("ML_ROW_RETRY_MAX", "10")),
            row_retry_interval_seconds=float(os.environ.get("ML_ROW_RETRY_INTERVAL_SECONDS", "1.0")),
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="G-36 ML 정탐 확률 서비스")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Kafka/모델에 연결하지 않고 설정과 패키지 로딩만 확인하고 종료한다.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    args = build_parser().parse_args(argv)
    cfg = ServiceConfig.from_env()

    if args.check:
        print(
            f"ml-service config ok (topic={cfg.kafka_topic}, group={cfg.kafka_group_id}, "
            f"api={cfg.alert_api_base_url}{cfg.alert_api_path_template}, model={cfg.model_path})"
        )
        return 0

    # 시작 시 모델 읽기 실패 시 재시도 후 Error 로그 + 종료 (Kafka 오프셋 미커밋)
    try:
        scorer = LightGBMBundleScorer.from_file(
            cfg.model_path,
            max_attempts=cfg.model_load_max_attempts,
            retry_delay_seconds=cfg.model_load_retry_delay_seconds,
        )
    except ModelLoadError:
        return 1

    client = HttpAlertClient(
        cfg.alert_api_base_url,
        path_template=cfg.alert_api_path_template,
        method=cfg.alert_api_method,
        auth_token=cfg.alert_api_token,
    )
    consumer = create_kafka_consumer(
        cfg.kafka_bootstrap_servers,
        group_id=cfg.kafka_group_id,
    )

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: object) -> None:
        logger.info("종료 신호 수신 (signal=%s) — 현재 건 처리 후 종료합니다.", signum)
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    logger.info(
        "ML 정탐 확률 서비스 시작 (topic=%s, group=%s, api=%s)",
        cfg.kafka_topic,
        cfg.kafka_group_id,
        cfg.alert_api_base_url,
    )
    run_consumer_loop(
        consumer,
        scorer,
        client,
        topic=cfg.kafka_topic,
        retry_max=cfg.row_retry_max,
        retry_interval_seconds=cfg.row_retry_interval_seconds,
        stop_event=stop_event,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
