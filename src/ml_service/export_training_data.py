"""G36-T-004 재학습 데이터 내보내기 스크립트 및 CLI.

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
- TODO (G-21 담당 확인 후 반영):
  - 알림 한 건과 원본 이벤트(Elasticsearch)를 맞추는 조인 열
  - 개발용(dev) 검증 줄을 가려내는 정확한 SQL ON 조건
"""

from __future__ import annotations

import argparse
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
    occurred = row.get("occurred_at")
    if hasattr(occurred, "isoformat"):
        occurred = occurred.isoformat()
    return {
        "detection_id": row.get("detection_id"),
        "source_type": row.get("source_type"),
        "rule_id": row.get("rule_id"),
        "occurred_at": occurred,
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


# 참고용 SQL 뼈대 (G-21 조인 열 확정 후 ON 절 교체)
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


def fetch_export_rows(connection: Any, sql: str = DRAFT_SQL_TEMPLATE) -> list[dict[str, Any]]:
    """DB-API 2.0 커넥션에서 재학습 대상 행을 조회해 딕셔너리 목록으로 반환한다."""
    cursor = connection.cursor()
    try:
        cursor.execute(sql)
        columns = [desc[0] for desc in (cursor.description or [])]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]
    finally:
        cursor.close()


def export_from_database(
    connection: Any,
    output_dir: str | Path,
    *,
    sql: str = DRAFT_SQL_TEMPLATE,
    export_date: date | None = None,
) -> tuple[Path, int, int]:
    """DB에서 조회한 행을 필터링해 ml_export_YYYYMMDD.jsonl로 저장한다."""
    rows = fetch_export_rows(connection, sql=sql)
    return export_records_to_jsonl(rows, output_dir, export_date=export_date)


def _iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="G36-T-004 재학습 데이터 JSONL 내보내기")
    parser.add_argument("--output-dir", required=True, help="ml_export_YYYYMMDD.jsonl을 저장할 폴더")
    parser.add_argument("--date", default=None, help="파일명 날짜 (YYYY-MM-DD, 기본 오늘)")
    parser.add_argument("--input-jsonl", default=None, help="DB 대신 로컬 JSONL 파일에서 읽어 필터링 시험")
    parser.add_argument("--host", default=os.environ.get("PGHOST", "localhost"), help="PostgreSQL 호스트")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PGPORT", "5432")), help="PostgreSQL 포트")
    parser.add_argument("--dbname", default=os.environ.get("PGDATABASE", "soc"), help="PostgreSQL DB 이름")
    parser.add_argument("--user", default=os.environ.get("PGUSER", "ml_export"), help="읽기 전용 DB 계정")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target_date = date.fromisoformat(args.date) if args.date else date.today()

    if args.input_jsonl:
        out_path, kept, skipped = export_records_to_jsonl(
            _iter_jsonl(Path(args.input_jsonl)),
            args.output_dir,
            export_date=target_date,
        )
        print(f"내보내기 완료: {out_path} (저장 {kept}건, 제외 {skipped}건)")
        return 0

    import psycopg2

    password = get_db_password()
    conn = psycopg2.connect(
        host=args.host,
        port=args.port,
        dbname=args.dbname,
        user=args.user,
        password=password,
    )
    try:
        out_path, kept, skipped = export_from_database(
            conn,
            args.output_dir,
            export_date=target_date,
        )
    finally:
        conn.close()

    print(f"내보내기 완료: {out_path} (저장 {kept}건, 제외 {skipped}건)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
