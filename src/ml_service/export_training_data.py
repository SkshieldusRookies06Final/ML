"""G36-T-004 재학습 데이터 내보내기 스크립트 초안.

기준 명세: Document main e6d36ee (ADR-126, ADR-169, ADR-173, G-36_MLProbability.md)
- 한 건 규칙 알림(engine == "simple")의 요원 판정과 개발용(dev) 검증 데이터 줄에 맞는 알림만 꺼낸다.
- 제외 대상:
  - 건수 규칙 알림 (engine != "simple")
  - 정상 행위 판정 (verdict == "BENIGN")
  - 판정이 아직 없는 알림 (verdict가 None 또는 빈 문자열)
  - 평가용(eval) · 시연용(demo) 시험 알림
- 형식: JSONL (웹 주소의 쉼표·따옴표로 CSV가 깨지는 문제 방지)
- 파일명: ml_export_YYYYMMDD.jsonl (원본 이벤트 7일 보관 만료 전 매일 1회 수동 실행)
- DB 계정: 읽기 전용 ml_export (환경변수 ML_EXPORT_DB_PASSWORD)
- 테이블 (ADR-173, 자기 스키마 없음): alert.alerts · report.ground_truth
- TODO (G-21 담당 손인선 확인 후 반영):
  - 알림 한 건과 원본 이벤트(Elasticsearch)를 맞추는 조인 열
  - 개발용(dev) 검증 줄을 가려내는 정확한 SQL 질의
"""

from __future__ import annotations

import json
import os
from datetime import date
from pathlib import Path
from typing import Any, Iterable, Mapping

EXCLUDED_VERDICTS = {"BENIGN"}
EXCLUDED_PURPOSES = {"eval", "demo", "평가용", "시연용"}
ALLOWED_PURPOSES = {"dev", "개발용"}


def is_exportable_record(row: Mapping[str, Any]) -> bool:
    """재학습 JSONL에 포함할 수 있는 레코드인지 판정한다."""
    if not isinstance(row, Mapping):
        return False

    # 1. 한 건 규칙 알림만
    if row.get("engine") != "simple":
        return False

    # 2. 요원 판정 필수 (BENIGN · 빈 값 제외)
    verdict = row.get("verdict")
    if not isinstance(verdict, str) or not verdict.strip():
        return False
    if verdict.strip().upper() in EXCLUDED_VERDICTS:
        return False

    # 3. 검증 데이터 용도가 있으면 평가용·시연용 제외, 개발용만 허용
    # (일반 운영 알림처럼 purpose가 None/미지정인 경우는 요원 판정이 있으므로 포함)
    purpose = row.get("ground_truth_purpose")
    if purpose is not None and str(purpose).strip() != "":
        p_norm = str(purpose).strip().lower()
        if p_norm in EXCLUDED_PURPOSES:
            return False
        if p_norm not in ALLOWED_PURPOSES:
            return False

    return True


def to_export_item(row: Mapping[str, Any]) -> dict[str, Any]:
    """학습용 JSONL 한 줄로 정규화한다 (비밀 값·인증 정보는 넣지 않음)."""
    return {
        "detection_id": row.get("detection_id"),
        "source_type": row.get("source_type"),
        "rule_id": row.get("rule_id"),
        "occurred_at": row.get("occurred_at"),
        "verdict": str(row["verdict"]).strip(),
        "http_method": row.get("http_method"),
        "url_path": row.get("url_path"),
        "url_query": row.get("url_query"),
        "ground_truth_purpose": row.get("ground_truth_purpose"),
    }


def export_records_to_jsonl(
    rows: Iterable[Mapping[str, Any]],
    output_dir: str | Path,
    *,
    export_date: date | None = None,
) -> tuple[Path, int, int]:
    """조건에 맞는 행만 걸러 ml_export_YYYYMMDD.jsonl로 저장한다.

    반환: (저장 경로, 저장된 건수, 제외된 건수)
    """
    target_date = export_date or date.today()
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"ml_export_{target_date.strftime('%Y%m%d')}.jsonl"

    kept = 0
    skipped = 0
    with out_path.open("w", encoding="utf-8", newline="\n") as f:
        for row in rows:
            if not is_exportable_record(row):
                skipped += 1
                continue
            item = to_export_item(row)
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
            kept += 1

    return out_path, kept, skipped


def get_db_password() -> str:
    """읽기 전용 ml_export 계정의 비밀번호를 환경변수에서 읽는다 (하드코딩 금지)."""
    pw = os.environ.get("ML_EXPORT_DB_PASSWORD", "")
    if not pw:
        raise RuntimeError("환경변수 ML_EXPORT_DB_PASSWORD가 비어 있습니다.")
    return pw


# 참고용 SQL 뼈대 (G-21 조인 열 확정 후 완성)
DRAFT_SQL_TEMPLATE = """
SELECT
    a.detection_id,
    a.source_type,
    a.rule_id,
    a.engine,
    a.occurred_at,
    a.verdict,
    g.purpose AS ground_truth_purpose
FROM alert.alerts AS a
LEFT JOIN report.ground_truth AS g
    ON FALSE -- TODO(G-21): 알림과 검증 데이터 매칭 조건 확정 후 교체
WHERE a.engine = 'simple'
  AND a.verdict IS NOT NULL
  AND a.verdict <> ''
  AND a.verdict <> 'BENIGN'
  AND a.occurred_at >= NOW() - INTERVAL '7 days';
""".strip()
