"""G36-T-004 학습 데이터 내보내기 스크립트 및 CLI (ADR-126 · ADR-169 · ADR-173).

- 꺼내는 것: 한 건 규칙 알림 가운데 요원 판정이 정탐 · 오탐이고, 개발용(dev) 검증 데이터 줄에 맞는 것.
- 빼는 것: 건수 규칙 · 정상 행위(BENIGN) · 판정이 빈 알림 · 평가용(eval) · 시연용(demo) 시험의 알림 ·
  검증 데이터의 어느 줄과도 맞지 않는 알림(개발용 시험의 알림인지 알 수 없다).
- 알림과 검증 데이터 줄은 G-21 명세 "맞추는 법"(규칙 · 대상 · 시각)으로 맞춘다.
- 알림에는 웹 요청 내용이 없다. 원본 이벤트(정규화 로그) JSONL을 주면 02-3_Alert.md의 detection_id
  계산식으로 원본을 찾아 메서드 · 주소 · 쿼리를 채운다. 쿼리의 민감한 값은 알림과 같게 ***로 가린다(G-06 명세).
- 결과: ml_export_YYYYMMDD.jsonl. 원본 이벤트가 7일 뒤 지워지기 전에 매일 한 번 사람이 돌린다.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from collections import Counter
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

EXPORTED_VERDICTS = {"TRUE_POSITIVE", "FALSE_POSITIVE"}
DEV_PURPOSE = "dev"
GT_MARGIN = timedelta(seconds=60)  # G-21 gt_margin_seconds
WEB_FIELDS = ("http_method", "url_path", "url_query")
# G-06 명세의 가리는 키에서 _ · -를 지운 것. 탐지 엔진 maskUrlQuery의 목록과 같아야 한다.
SENSITIVE_QUERY_KEYS = frozenset({
    "password", "passwd", "pwd", "token", "accesstoken", "refreshtoken",
    "apikey", "secret", "session", "sessionid", "email",
})
_JAVA_TRIM = "".join(map(chr, range(33)))  # 탐지 엔진의 trim()이 지우는 글자

# 빼는 규칙은 아래 파이썬 함수 한 곳에만 둔다. SQL은 읽을 범위만 정한다.
ALERTS_SQL = """
SELECT detection_id, source_type, rule_id, engine, matched_rules, occurred_at, verdict
FROM alert.alerts
WHERE occurred_at >= now() - INTERVAL '7 days'
ORDER BY occurred_at, detection_id
""".strip()

GROUND_TRUTH_SQL = """
SELECT started_at, ended_at, purpose, target, expected_rules, is_late
FROM report.ground_truth
""".strip()


def _as_time(value: Any) -> datetime:
    """DB의 시각이나 ISO 8601 문자열을 시간대가 있는 시각으로 바꾼다."""
    moment = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError(f"시간대가 없는 시각입니다: {value}")
    return moment


def matches_ground_truth(alert: Mapping[str, Any], line: Mapping[str, Any]) -> bool:
    """G-21 "맞추는 법": 규칙과 대상은 matched_rules의 같은 항목으로, 시각은 앞뒤 60초 여유로 맞춘다."""
    occurred = _as_time(alert["occurred_at"])
    if not _as_time(line["started_at"]) - GT_MARGIN <= occurred <= _as_time(line["ended_at"]) + GT_MARGIN:
        return False
    return any(
        item["rule_id"] in line["expected_rules"] and line["target"] in map(str, item["group"].values())
        for item in alert["matched_rules"]
    )


def exclusion_reason(alert: Mapping[str, Any], ground_truth: Sequence[Mapping[str, Any]]) -> str | None:
    """학습에 쓰지 않는 까닭을 돌려준다. 써도 되면 None."""
    if alert.get("engine") != "simple":
        return "건수 규칙"
    verdict = alert.get("verdict")
    if not verdict:
        return "판정 없음"
    if verdict == "BENIGN":
        return "정상 행위"
    if verdict not in EXPORTED_VERDICTS:
        return "모르는 판정 값"

    matched = [line for line in ground_truth if matches_ground_truth(alert, line)]
    # 평가용 · 시연용 줄에 하나라도 맞으면 뺀다. 늦게 적은 줄(is_late)이어도 평가 데이터가 섞이지 않게 뺀다.
    if any(line["purpose"] != DEV_PURPOSE for line in matched):
        return "평가용 · 시연용"
    # 늦게 적은 줄은 근거로 쓰지 않는다(G-21).
    if not any(not line["is_late"] for line in matched):
        return "맞는 개발용 줄 없음"
    return None


def detection_id_for(event_id: str, rule_ids: Iterable[str]) -> str:
    """한 건 규칙의 detection_id (02-3_Alert.md): event_id + '|' + 규칙 번호(오름차순, ',' 연결)의 SHA-256."""
    return hashlib.sha256(f"{event_id}|{','.join(sorted(rule_ids))}".encode("utf-8")).hexdigest()


def find_source_events(
    alerts: Iterable[Mapping[str, Any]], events: Iterable[Mapping[str, Any]]
) -> dict[str, Mapping[str, Any]]:
    """알림마다 원본 이벤트를 찾아 {detection_id: 이벤트}로 돌려준다."""
    wanted: set[str] = set()
    rule_sets: set[tuple[str, ...]] = set()
    for alert in alerts:
        wanted.add(alert["detection_id"])
        rule_sets.add(tuple(sorted(item["rule_id"] for item in alert["matched_rules"])))

    found: dict[str, Mapping[str, Any]] = {}
    for event in events:
        for rule_ids in rule_sets:
            detection_id = detection_id_for(event["event_id"], rule_ids)
            if detection_id in wanted:
                found[detection_id] = event
    return found


def mask_url_query(query: str) -> str:
    """탐지 엔진(G-06)이 알림에 싣는 것과 같게 민감한 파라미터의 값만 ***로 가린다.

    원본 이벤트는 가려져 있지 않다. 그대로 학습하면 /predict가 받는 값과 달라진다.
    """
    prefix, body = ("?", query[1:]) if query.startswith("?") else ("", query)
    pairs = []
    for pair in body.split("&"):
        key, equals, _ = pair.partition("=")
        name = key.strip(_JAVA_TRIM).lower().replace("_", "").replace("-", "")
        pairs.append(f"{key}=***" if equals and name in SENSITIVE_QUERY_KEYS else pair)
    return prefix + "&".join(pairs)


def to_export_item(alert: Mapping[str, Any], event: Mapping[str, Any] | None) -> dict[str, Any]:
    """학습용 JSONL 한 줄을 만든다. 출발지 주소 · 쿠키 · 헤더는 넣지 않는다."""
    item = {
        "detection_id": alert["detection_id"],
        "source_type": alert["source_type"],
        "rule_id": alert["rule_id"],
        "matched_rule_ids": [matched["rule_id"] for matched in alert["matched_rules"]],
        "occurred_at": _as_time(alert["occurred_at"]).isoformat(),
        "verdict": alert["verdict"],
    }
    item.update({name: (event or {}).get(name) for name in WEB_FIELDS})
    if item["url_query"]:
        item["url_query"] = mask_url_query(item["url_query"])
    return item


def export_records_to_jsonl(
    alerts: Iterable[Mapping[str, Any]],
    ground_truth: Iterable[Mapping[str, Any]],
    output_dir: str | Path,
    *,
    events: Iterable[Mapping[str, Any]] | None = None,
    export_date: date | None = None,
) -> tuple[Path, int, Counter[str]]:
    """써도 되는 알림만 ml_export_YYYYMMDD.jsonl로 저장한다.

    반환: (저장 경로, 저장한 건수, 까닭마다 뺀 건수)
    events를 주면 원본을 찾지 못한 알림도 뺀다. 요청 내용이 없으면 학습에 쓸 수 없다.
    """
    lines = list(ground_truth)
    kept: list[Mapping[str, Any]] = []
    skipped: Counter[str] = Counter()
    for alert in alerts:
        reason = exclusion_reason(alert, lines)
        if reason:
            skipped[reason] += 1
        else:
            kept.append(alert)

    found: dict[str, Mapping[str, Any]] = {}
    if events is not None:
        found = find_source_events(kept, events)
        missing = [alert for alert in kept if alert["detection_id"] not in found]
        if missing:
            skipped["원본 이벤트 없음"] = len(missing)
        kept = [alert for alert in kept if alert["detection_id"] in found]

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"ml_export_{(export_date or date.today()).strftime('%Y%m%d')}.jsonl"
    with out_path.open("w", encoding="utf-8", newline="\n") as f:
        for alert in kept:
            item = to_export_item(alert, found.get(alert["detection_id"]))
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return out_path, len(kept), skipped


def get_db_password() -> str:
    """읽기 전용 ml_export 계정의 비밀번호를 환경변수에서 읽는다 (하드코딩 금지)."""
    pw = os.environ.get("ML_EXPORT_DB_PASSWORD", "")
    if not pw:
        raise RuntimeError("환경변수 ML_EXPORT_DB_PASSWORD가 비어 있습니다.")
    return pw


def fetch_rows(connection: Any, sql: str) -> list[dict[str, Any]]:
    """DB-API 2.0 커넥션에서 조회해 딕셔너리 목록으로 돌려준다."""
    cursor = connection.cursor()
    try:
        cursor.execute(sql)
        columns = [desc[0] for desc in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]
    finally:
        cursor.close()


def _iter_jsonl(path: str | Path) -> Iterable[dict[str, Any]]:
    # PowerShell이 만든 파일의 맨 앞 표시(BOM)도 읽는다.
    with Path(path).open("r", encoding="utf-8-sig") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="G36-T-004 학습 데이터 JSONL 내보내기")
    parser.add_argument("--output-dir", required=True, help="ml_export_YYYYMMDD.jsonl을 저장할 폴더")
    parser.add_argument("--date", default=None, help="파일명 날짜 (YYYY-MM-DD, 기본 오늘)")
    parser.add_argument("--events-jsonl", default=None, help="원본 이벤트(정규화 로그) JSONL. 요청 내용을 채운다")
    parser.add_argument("--alerts-jsonl", default=None, help="DB 대신 읽을 알림 JSONL (--ground-truth-jsonl과 함께)")
    parser.add_argument("--ground-truth-jsonl", default=None, help="DB 대신 읽을 검증 데이터 JSONL")
    parser.add_argument("--host", default=os.environ.get("PGHOST", "localhost"), help="PostgreSQL 호스트")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PGPORT", "5432")), help="PostgreSQL 포트")
    parser.add_argument("--dbname", default=os.environ.get("PGDATABASE", "soc"), help="PostgreSQL DB 이름")
    parser.add_argument("--user", default=os.environ.get("PGUSER", "ml_export"), help="읽기 전용 DB 계정")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if bool(args.alerts_jsonl) != bool(args.ground_truth_jsonl):
        parser.error("--alerts-jsonl과 --ground-truth-jsonl은 함께 적어야 합니다.")

    if args.alerts_jsonl:
        alerts: Iterable[dict[str, Any]] = _iter_jsonl(args.alerts_jsonl)
        ground_truth: Iterable[dict[str, Any]] = _iter_jsonl(args.ground_truth_jsonl)
    else:
        import psycopg2

        conn = psycopg2.connect(
            host=args.host, port=args.port, dbname=args.dbname, user=args.user, password=get_db_password()
        )
        try:
            alerts = fetch_rows(conn, ALERTS_SQL)
            ground_truth = fetch_rows(conn, GROUND_TRUTH_SQL)
        finally:
            conn.close()

    out_path, kept, skipped = export_records_to_jsonl(
        alerts,
        ground_truth,
        args.output_dir,
        events=_iter_jsonl(args.events_jsonl) if args.events_jsonl else None,
        export_date=date.fromisoformat(args.date) if args.date else None,
    )
    print(f"내보내기 완료: {out_path} (저장 {kept}건, 제외 {sum(skipped.values())}건)")
    for reason, count in skipped.items():
        print(f"  제외 - {reason}: {count}건")
    if kept and not args.events_jsonl:
        print("주의: --events-jsonl이 없어 요청 내용이 비어 있습니다. 이 파일만으로는 학습할 수 없습니다.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
