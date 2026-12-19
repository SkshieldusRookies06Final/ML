"""G-36 알림 서비스 내부 API 클라이언트 초안 (G36-T-001 · G36-T-002).

기준 명세: Document main e6d36ee (ADR-172, G-36_MLProbability.md)
- ML 서비스는 DB에 직접 쓰지 않고, detection_id와 ml_probability만 알림 서비스 내부 API로 넘긴다.
- 행이 아직 없다는 응답(404 / RowNotFoundError)이면 ml_row_retry_interval_seconds(기본 1초) 간격으로
  ml_row_retry_max(기본 10번) 다시 부른다. 그래도 없으면 Warn 로그를 남기고 False를 반환해 넘어간다.
- 실제 API 경로·모양은 G-07 담당(윤동호) 확정 전까지 FakeAlertClient 또는 urllib 기반 초안으로 사용한다.
"""

from __future__ import annotations

import logging
import time
from typing import Callable, Protocol

logger = logging.getLogger(__name__)


class RowNotFoundError(Exception):
    """알림 서비스에 해당 detection_id 행이 아직 저장되지 않았을 때."""


class AlertServiceClient(Protocol):
    """알림 서비스 내부 API 최소 인터페이스."""

    def save_probability(self, detection_id: str, ml_probability: float | None) -> None:
        """확률 1건을 저장 요청한다. 행이 없으면 RowNotFoundError를 던진다."""
        ...


def send_probability_with_retry(
    client: AlertServiceClient,
    detection_id: str,
    ml_probability: float | None,
    *,
    retry_max: int = 10,
    retry_interval_seconds: float = 1.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    """알림 서비스에 정탐 확률을 넘긴다.

    행이 없을 때(RowNotFoundError)만 최대 retry_max번 재시도한다(최초 1회 + 재시도 retry_max회).
    그 밖의 오류(네트워크·서버 오류)는 Warn 로그 후 False를 반환한다(정책 확정 시 재조정).
    """
    if retry_max < 0:
        raise ValueError("retry_max는 0 이상이어야 합니다.")

    total_attempts = 1 + retry_max
    for attempt in range(1, total_attempts + 1):
        try:
            client.save_probability(detection_id, ml_probability)
            return True
        except RowNotFoundError:
            if attempt < total_attempts:
                logger.info(
                    "알림 행이 아직 없음 — 재시도 예정 (detection_id=%s, attempt=%d/%d)",
                    detection_id,
                    attempt,
                    total_attempts,
                )
                if retry_interval_seconds > 0:
                    sleep_fn(retry_interval_seconds)
            else:
                logger.warning(
                    "알림 행이 끝내 없음 — null로 두고 넘어감 (detection_id=%s, attempts=%d)",
                    detection_id,
                    total_attempts,
                )
                return False
        except Exception as exc:  # noqa: BLE001
            # 알림 서비스에 닿지 못할 때의 최종 처리는 G-36 정하지 못한 것(G-07과 협의)
            logger.warning(
                "알림 서비스 호출 실패 — 넘어감 (detection_id=%s, error=%s)",
                detection_id,
                exc,
            )
            return False

    return False


class FakeAlertClient:
    """G-07 내부 API 확정 전 로컬 테스트용 가짜 클라이언트."""

    def __init__(self, *, missing_before_success: dict[str, int] | None = None) -> None:
        self.missing_before_success = dict(missing_before_success or {})
        self.calls: dict[str, int] = {}
        self.saved: dict[str, float | None] = {}

    def save_probability(self, detection_id: str, ml_probability: float | None) -> None:
        count = self.calls.get(detection_id, 0) + 1
        self.calls[detection_id] = count
        need = self.missing_before_success.get(detection_id, 0)
        if count <= need:
            raise RowNotFoundError(f"row not ready: {detection_id} ({count}/{need})")
        self.saved[detection_id] = ml_probability
