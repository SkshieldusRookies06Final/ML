# G-36 ML 서비스 컨테이너 이미지 (Python 3.12 · LightGBM · POST /predict API).
# 주의:
# - 모델 파일(model_bundle.joblib) 전달 방식은 G36-T-005 협의 항목이므로 이미지에 포함하지 않는다.
# - 비밀번호·API 토큰 등 비밀값은 이미지에 넣지 않고 실행 시 환경변수로 주입한다.

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    OMP_NUM_THREADS=1 \
    MODEL_PATH=/app/models/model_bundle.joblib \
    ML_HOST=0.0.0.0 \
    ML_PORT=8000

WORKDIR /app

# LightGBM 런타임 필수 공유 라이브러리(OpenMP)
RUN apt-get update \
    && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
COPY src ./src

RUN pip install --no-cache-dir .

RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

CMD ["python", "-m", "ml_service"]
