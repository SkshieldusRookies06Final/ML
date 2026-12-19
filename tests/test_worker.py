"""G-36 Kafka 워커 루프 · 오류 격리 · 중지 후 재기동 복구(G36-T-001~003) 단위 테스트."""

from __future__ import annotations

import json
import logging
import threading

from ml_service.__main__ import main as service_main
from ml_service.alert_client import FakeAlertClient
from ml_service.worker import process_raw_message, run_consumer_loop


class StubScorer:
    def __init__(self, prob: float = 0.85):
        self.prob = prob
        self.calls: list[tuple[str, str, str]] = []

    def predict_raw(self, method: str, path: str, query: str) -> float:
        self.calls.append((method, path, query))
        return self.prob


class FakeKafkaMessage:
    def __init__(self, value: bytes | str | None, offset: int, err=None):
        self._value = value
        self.offset = offset
        self._err = err

    def error(self):
        return self._err

    def value(self):
        return self._value


class FakeTopicLog:
    """오프셋 커밋과 재기동 복구(G36-T-003)를 검증하는 가짜 Kafka 토픽."""

    def __init__(self, payloads: list[bytes | str | None]):
        self.payloads = list(payloads)
        self.committed_offset = 0


class FakeKafkaConsumer:
    def __init__(self, topic_log: FakeTopicLog):
        self.topic_log = topic_log
        self.cursor = topic_log.committed_offset
        self.subscribed: list[str] = []
        self.closed = False

    def subscribe(self, topics: list[str]) -> None:
        self.subscribed = list(topics)

    def poll(self, timeout: float = 1.0):
        if self.cursor >= len(self.topic_log.payloads):
            return None
        msg = FakeKafkaMessage(self.topic_log.payloads[self.cursor], self.cursor)
        self.cursor += 1
        return msg

    def commit(self, message=None, asynchronous: bool = False):
        if message is not None:
            self.topic_log.committed_offset = message.offset + 1

    def close(self) -> None:
        self.closed = True


def _waf_alert_bytes(detection_id: str) -> bytes:
    return json.dumps(
        {
            "detection_id": detection_id,
            "engine": "simple",
            "source_type": "aws_waf",
            "http_method": "GET",
            "url_path": "/rest/products/search",
            "url_query": "q=' OR 1=1--",
        }
    ).encode("utf-8")


# --- G36-T-001 · T-002: 단건 처리 및 깨진 메시지·건수 규칙·없는 행 격리 ---

def test_process_raw_message_saves_valid_waf_alert():
    scorer = StubScorer(0.912345)
    client = FakeAlertClient()
    status = process_raw_message(_waf_alert_bytes("det-ok"), scorer, client)
    assert status == "saved"
    assert client.saved["det-ok"] == 0.912345


def test_process_raw_message_skips_broken_json_and_invalid_utf8(caplog):
    scorer = StubScorer()
    client = FakeAlertClient()
    with caplog.at_level(logging.WARNING):
        assert process_raw_message(b"{broken-json", scorer, client) == "invalid_json"
        assert process_raw_message(b"\xff\xfe\xfd", scorer, client) == "invalid_json"
        assert process_raw_message(b"[1, 2, 3]", scorer, client) == "invalid_json"
    assert scorer.calls == []
    assert client.saved == {}


def test_process_raw_message_skips_missing_detection_id_and_threshold():
    scorer = StubScorer()
    client = FakeAlertClient()
    no_id = json.dumps({"engine": "simple", "source_type": "aws_waf", "url_path": "/a"}).encode("utf-8")
    threshold = json.dumps(
        {"detection_id": "det-th", "engine": "threshold", "source_type": "aws_waf", "url_path": "/a"}
    ).encode("utf-8")
    assert process_raw_message(no_id, scorer, client) == "missing_detection_id"
    assert process_raw_message(threshold, scorer, client) == "skipped"
    assert scorer.calls == []
    assert client.saved == {}


def test_worker_continues_after_broken_message_and_missing_row():
    topic_log = FakeTopicLog(
        [
            b"{not-json",
            _waf_alert_bytes("det-missing"),
            _waf_alert_bytes("det-good"),
        ]
    )
    consumer = FakeKafkaConsumer(topic_log)
    scorer = StubScorer(0.77)
    client = FakeAlertClient(missing_before_success={"det-missing": 99})

    counts = run_consumer_loop(
        consumer,
        scorer,
        client,
        retry_max=2,
        retry_interval_seconds=0,
        max_messages=3,
    )
    assert consumer.subscribed == ["alerts.new"]
    assert consumer.closed is True
    assert counts["invalid_json"] == 1
    assert counts["save_failed"] == 1
    assert counts["saved"] == 1
    assert client.saved == {"det-good": 0.77}
    assert topic_log.committed_offset == 3


# --- G36-T-003: 중지 후 재기동 시 밀린 알림 10건 복구 ---

def test_worker_recovers_10_backlogged_alerts_after_restart():
    topic_log = FakeTopicLog([_waf_alert_bytes(f"det-{i:02d}") for i in range(10)])
    scorer = StubScorer(0.88)
    client = FakeAlertClient()

    # 1차 기동: 3건만 처리하고 중지(3건만 오프셋 커밋됨)
    c1 = FakeKafkaConsumer(topic_log)
    counts1 = run_consumer_loop(c1, scorer, client, max_messages=3, retry_interval_seconds=0)
    assert counts1["saved"] == 3
    assert topic_log.committed_offset == 3
    assert len(client.saved) == 3

    # 2차 재기동: 커밋되지 않은 4~10번(7건)을 이어서 전부 채움
    c2 = FakeKafkaConsumer(topic_log)
    counts2 = run_consumer_loop(c2, scorer, client, max_messages=7, retry_interval_seconds=0)
    assert counts2["saved"] == 7
    assert topic_log.committed_offset == 10
    assert len(client.saved) == 10
    assert set(client.saved.keys()) == {f"det-{i:02d}" for i in range(10)}


def test_worker_respects_stop_event():
    topic_log = FakeTopicLog([_waf_alert_bytes("det-stop")])
    consumer = FakeKafkaConsumer(topic_log)
    stop = threading.Event()
    stop.set()
    counts = run_consumer_loop(consumer, StubScorer(), FakeAlertClient(), stop_event=stop)
    assert counts["saved"] == 0
    assert topic_log.committed_offset == 0
    assert consumer.closed is True


# --- __main__ CLI 점검 ---

def test_service_main_check_mode():
    assert service_main(["--check"]) == 0


def test_service_main_exits_nonzero_when_model_missing(monkeypatch):
    monkeypatch.setenv("MODEL_PATH", "/nonexistent/missing_model.joblib")
    monkeypatch.setattr("ml_service.__main__.ServiceConfig.model_load_retry_delay_seconds", 0.0)
    assert service_main([]) == 1
