"""G-36 Kafka alerts.new 소비자 워커 루프 (G36-T-001 · G36-T-002 · G36-T-003).

기준 명세: Document main e6d36ee (ADR-118, ADR-172, G-36_MLProbability.md)
- 소비자 그룹: ml-probability (알림 처리 작업과 분리)
- 수동 오프셋 커밋(enable.auto.commit=False): 처리 끝난 건만 커밋해 중지 후 재기동 시 밀린 알림을 채운다(G36-T-003).
- 깨진 메시지(UTF-8/JSON 오류)·detection_id 누락·계산 실패·없는 행은 Warn 로그 후 넘어가고 서비스를 멈추지 않는다(G36-T-002).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any, Callable, Mapping, Protocol

from ml_service.alert_client import AlertServiceClient, send_probability_with_retry
from ml_service.scorer import ProbabilityScorer, score_alert

logger = logging.getLogger(__name__)

DEFAULT_TOPIC = "alerts.new"
DEFAULT_GROUP_ID = "ml-probability"


class KafkaMessageLike(Protocol):
    """confluent_kafka.Message의 최소 인터페이스."""

    def error(self) -> Any: ...
    def value(self) -> bytes | str | None: ...


class KafkaConsumerLike(Protocol):
    """confluent_kafka.Consumer의 최소 인터페이스."""

    def subscribe(self, topics: list[str]) -> None: ...
    def poll(self, timeout: float = 1.0) -> KafkaMessageLike | None: ...
    def commit(self, message: Any = None, asynchronous: bool = False) -> Any: ...
    def close(self) -> None: ...


def create_kafka_consumer(
    bootstrap_servers: str,
    *,
    group_id: str = DEFAULT_GROUP_ID,
    auto_offset_reset: str = "earliest",
) -> Any:
    """수동 커밋(enable.auto.commit=False) 설정으로 Kafka 소비자를 생성한다."""
    from confluent_kafka import Consumer

    return Consumer(
        {
            "bootstrap.servers": bootstrap_servers,
            "group.id": group_id,
            "enable.auto.commit": False,
            "auto.offset.reset": auto_offset_reset,
        }
    )


def _decode_alert_payload(raw_value: bytes | str | None) -> Mapping[str, Any] | None:
    if raw_value is None:
        logger.warning("빈 메시지 수신 — 건너뜀")
        return None
    if isinstance(raw_value, bytes):
        try:
            text = raw_value.decode("utf-8")
        except UnicodeDecodeError as exc:
            logger.warning("UTF-8 디코딩 실패 — 건너뜀 (error=%s)", exc)
            return None
    elif isinstance(raw_value, str):
        text = raw_value
    else:
        logger.warning("알 수 없는 메시지 형식 — 건너뜀 (type=%s)", type(raw_value).__name__)
        return None

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("깨진 JSON 메시지 — 건너뜀 (error=%s)", exc)
        return None

    if not isinstance(parsed, Mapping):
        logger.warning("JSON 루트가 객체가 아님 — 건너뜀 (type=%s)", type(parsed).__name__)
        return None

    return parsed


def process_raw_message(
    raw_value: bytes | str | None,
    scorer: ProbabilityScorer,
    client: AlertServiceClient,
    *,
    retry_max: int = 10,
    retry_interval_seconds: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> str:
    """알림 메시지 1건을 해석·계산·저장한다.

    반환 상태:
    - "saved": 확률 계산 후 내부 API 저장 성공
    - "save_failed": 재시도/오류 끝에 저장 실패 (Warn 기록 후 다음 건 진행)
    - "skipped": 건수 규칙(threshold)·CloudTrail·웹 필드 없음·계산 실패로 null 유지
    - "invalid_json": 깨진 메시지
    - "missing_detection_id": detection_id 누락
    """
    alert = _decode_alert_payload(raw_value)
    if alert is None:
        return "invalid_json"

    detection_id = alert.get("detection_id")
    if not isinstance(detection_id, str) or not detection_id.strip():
        logger.warning("detection_id가 없는 알림 — 건너뜀")
        return "missing_detection_id"

    prob = score_alert(alert, scorer)
    if prob is None:
        return "skipped"

    ok = send_probability_with_retry(
        client,
        detection_id.strip(),
        prob,
        retry_max=retry_max,
        retry_interval_seconds=retry_interval_seconds,
        sleep_fn=sleep_fn,
    )
    return "saved" if ok else "save_failed"


def _is_partition_eof(err: Any) -> bool:
    code_fn = getattr(err, "code", None)
    if callable(code_fn):
        try:
            from confluent_kafka import KafkaError

            return code_fn() == KafkaError._PARTITION_EOF
        except Exception:  # noqa: BLE001
            return False
    return False


def run_consumer_loop(
    consumer: KafkaConsumerLike,
    scorer: ProbabilityScorer,
    client: AlertServiceClient,
    *,
    topic: str = DEFAULT_TOPIC,
    poll_timeout: float = 1.0,
    retry_max: int = 10,
    retry_interval_seconds: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    stop_event: threading.Event | None = None,
    max_messages: int | None = None,
) -> dict[str, int]:
    """토픽에서 알림을 읽어 순차 처리하고, 처리한 건마다 수동 커밋한다."""
    counts: dict[str, int] = {
        "saved": 0,
        "save_failed": 0,
        "skipped": 0,
        "invalid_json": 0,
        "missing_detection_id": 0,
        "kafka_error": 0,
    }
    processed = 0
    consumer.subscribe([topic])
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            if max_messages is not None and processed >= max_messages:
                break

            msg = consumer.poll(poll_timeout)
            if msg is None:
                continue

            err = msg.error()
            if err is not None:
                if _is_partition_eof(err):
                    continue
                logger.warning("Kafka 메시지 오류 — 건너뜀 (error=%s)", err)
                counts["kafka_error"] += 1
                continue

            status = process_raw_message(
                msg.value(),
                scorer,
                client,
                retry_max=retry_max,
                retry_interval_seconds=retry_interval_seconds,
                sleep_fn=sleep_fn,
            )
            counts[status] += 1
            processed += 1
            consumer.commit(message=msg, asynchronous=False)
    finally:
        consumer.close()

    return counts
