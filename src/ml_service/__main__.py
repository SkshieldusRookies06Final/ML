"""ML 정탐 확률 서비스 진입점 (G-36 입력 방식 확정 전 대기 스텁)."""

from __future__ import annotations

import os


def main() -> int:
    model_path = os.environ.get("MODEL_PATH", "/app/models/model_bundle.joblib")
    print(f"ml-service ready (entrypoint pending G-36 input decision, MODEL_PATH={model_path})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
