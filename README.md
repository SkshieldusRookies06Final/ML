# ml — ML 서비스(정탐 확률)

맡는 파트: ML 파트

| 폴더 | 무엇 |
|---|---|
| `src/ml_service/` | 클러스터 안 계산 API(`POST /predict`, `http://ml-service:8000`)로 알림의 정탐 확률(`probability`)을 계산해 돌려준다 (ADR-177 · ADR-178) |
| `training/` | 로컬 학습 — 공개 데이터로 먼저 학습하고 우리 알림과 요원 판정으로 다시 맞춘다 |
| `tests/` | 시험 |

클러스터에는 계산하는 파드만 올린다. 모델은 LightGBM, 런타임은 Python 3.12를 쓴다(문서 레포 [`docs/spec/G-36_MLProbability.md`](https://github.com/SkshieldusRookies06Final/Document/blob/main/docs/spec/G-36_MLProbability.md)).

## 처음 받았을 때
1. 같은 폴더에 `Document`와 이 레포를 나란히 받는다 — `폴더/Document` · `폴더/ml`.
2. Python 3 가상 환경을 만들고 `pip install -e . pytest` 뒤 `pytest`. 의존성은 `pyproject.toml`에 적는다.
- 컴포즈 파일 · 인수조건 시험(`tests/acceptance/`) · PostgreSQL 초기화 파일 · `.env.example`은 backend 레포에 있다(공통 결정 기록 ADR-154). 태스크의 `수정 허용`에 그 경로가 있으면 그 부분은 backend 레포에 같은 이름의 스토리 브랜치를 만들어 커밋한다.
- 이 레포를 고치는 태스크는 아래 [표](#이-레포를-고치는-태스크)에 있다.
- 올리기 전에 `node seams/check-scope.mjs G00-T-000 origin/develop`으로 수정 범위를 본다. 자동 검사(`.github/workflows/ci.yml`)는 `develop`으로 가는 스토리 PR에서 같은 것을 본다.

## 일하는 법

문서 레포 [깃허브 운영 규칙](https://github.com/SkshieldusRookies06Final/Document/blob/main/%EA%B9%83%ED%97%88%EB%B8%8C_%EC%9A%B4%EC%98%81_%EA%B7%9C%EC%B9%99.md)에서 이 레포에 닿는 것만 옮겼다. 규칙이 바뀌면 문서 레포가 맞다.

### 설계 문서
- 이 레포에 두지 않는다. 같은 폴더에 [문서 레포](https://github.com/SkshieldusRookies06Final/Document)와 이 레포를 나란히 받아(`폴더/Document` · `폴더/ml`) 읽는다. 정본은 문서 레포 하나다.
- 고칠 것이 보이면 이 레포가 아니라 문서 레포에 PR을 낸다.

### 브랜치
| 브랜치 | 무엇 | 어디서 만들고 어디로 합치나 |
|---|---|---|
| `main` | 배포할 것 | 통합 날의 `develop` · `hotfix/*`만 들어온다. 팀장이 승인하고 합친다(ADR-162) |
| `develop` | 다음 배포에 들어갈 것 | 스토리 브랜치 · `fix/*` · `hotfix/*`가 들어온다 |
| `feature/G-00a-이름` | 스토리 하나(스토리 브랜치, 예: `feature/G-06a-detect-engine`). 그 스토리의 태스크를 여기에 바로 커밋한다. 이 레포에 그 스토리의 태스크가 있으면 만들고, 다른 레포에도 같은 이름으로 만든다(ADR-160) | `develop`에서 만들어 `develop`으로. 스토리가 닫히면 걸치는 레포끼리 같은 날 합치고 지운다 |
| `fix/G00-T-000-영문-이름` | 통합에서 나온 버그 | `develop`에서 만들어 `develop`으로 |
| `hotfix/G00-T-000-영문-이름` | 배포된 것의 급한 버그 | `main`에서 만들어 `main`과 `develop`으로 |

`release/*`는 두지 않는다(ADR-159). 태스크마다 브랜치 · PR을 만들지 않는다(ADR-158).

- 스토리 브랜치 이름은 태스크 파일 머리 줄의 "브랜치"에 적힌 그대로 쓴다. 기능 이름의 표는 [깃허브 운영 규칙](https://github.com/SkshieldusRookies06Final/Document/blob/main/%EA%B9%83%ED%97%88%EB%B8%8C_%EC%9A%B4%EC%98%81_%EA%B7%9C%EC%B9%99.md) 2절에 있다.
- 자기 파트 폴더 밖은 태스크 `수정 허용`에 있는 경로만 고친다. 올리기 전에 `node seams/check-scope.mjs G00-T-000 origin/develop`으로 본다. 옆의 `Document`에서 태스크 파일을 읽는다. 자동 검사(`develop` · `main`으로 가는 PR에서만 돈다)는 PR의 커밋 제목에서 `[G00-T-000]`을 모아 같은 것을 본다.
- 컴포즈(`infra/docker-compose.yml`) · 인수 시험(`tests/acceptance/`) · DB 초기화(`data/`) · `.env.example`은 backend 레포에 있다(ADR-154). ML 서비스를 컴포즈에 올리는 줄도 backend 레포에 더한다.
- 스토리의 태스크 `수정 허용`에 `services/` · `infra/` · `tests/acceptance/` · `data/`가 같이 있으면 그 부분은 backend 레포에 같은 이름의 스토리 브랜치를 만들어 커밋한다.
- `main` · `develop`에는 직접 push하지 않는다. 다른 스토리의 브랜치에도 push하지 않는다.

### 태스크 하나를 끝내는 길
```
# 예 — 이 번호의 태스크는 아직 없다. 브랜치 이름은 태스크 파일의 "브랜치"를 그대로 쓴다
git fetch origin
git checkout feature/G-36-ml-probability                     # 스토리 브랜치가 있을 때
git checkout -b feature/G-36-ml-probability origin/develop   # 없을 때 — 그 스토리의 첫 태스크를 맡은 사람이 만든다
# 고치고 커밋한다 — 제목 앞에 [G36-T-001]
git pull --rebase origin feature/G-36-ml-probability         # 같은 브랜치의 남의 커밋을 받는다
git push -u origin feature/G-36-ml-probability
```
- 태스크 PR은 없다. 커밋을 올리면 Redmine 태스크 일감을 닫는다.
- rebase는 아직 올리지 않은 자기 커밋에만 한다. 올린 커밋(`main` · `develop` · 스토리 브랜치)은 rebase · squash · 강제 push로 바꾸지 않는다 — 같은 브랜치를 쓰는 사람의 커밋이 사라진다.

### 스토리를 닫는 길
- 스토리의 태스크가 다 끝나면 `feature/G-36-ml-probability` → `develop` PR을 낸다. 스토리가 다른 레포에 걸치면 그 레포에서도 같은 날 낸다.
- 같은 스토리의 다른 사람 한 명이 승인하고 스토리 담당이 merge commit으로 합친다(squash · rebase로 합치지 않는다 — 태스크 커밋의 `[G00-T-000]`이 남아야 한다). 혼자 하는 스토리면 다른 스토리의 한 명. 리뷰하는 사람은 커밋을 `[G00-T-000]`별로 본다.
- 합칠 때 커밋 메시지 끝에 `refs #일감번호`(Redmine 스토리 일감)를 적는다. 합치면 스토리 브랜치를 지운다.
- 스토리가 여러 주에 걸치면 매주 통합 뒤에 스토리 브랜치에 `develop`을 `--no-ff`로 합쳐 들인다.

### 통합 · 배포
- 통합 날(마지막 작업일 오후)에는 `develop`에 새 PR을 넣지 않고 핵심 경로를 확인한다. 버그는 `develop`에서 `fix/G00-T-000-영문-이름`을 만들어 고치고 `develop`으로 PR을 낸다.
- 통과하면 `develop` → `main` PR을 팀장이 승인하고 합친다(ADR-162). 태그 `S00`(스프린트 번호)을 붙인다. 레포 넷 모두 같은 태그를 붙인다.
- 급한 버그는 `main`에서 `hotfix/…`를 만들어 `main`으로 PR을 낸다. 팀장이 합친 뒤 같은 것을 `develop`에도 합친다.
- `main`에 들어가면 ML 서비스 이미지를 만들어 ECR에 올린다. 클러스터 배포는 infra 레포가 한다(ADR-161).

### 커밋 메시지
```
[G36-T-001] 무엇을 하는지 50자 안 — 명사형 끝(추가 · 수정 · 삭제 · 변경)

어떻게보다 왜를 쓴다. 한 줄 72자 안.

스토리: G-36
refs #일감번호
```
- 커밋 메시지의 설명은 한국어로 쓴다. 영어는 브랜치 이름과 접두어(`docs:` · `chore:`)만 쓴다. "수정" · "고침"만 쓰지 않는다.
- 태스크에 속하지 않는 커밋은 제목 앞에 README · 문서는 `docs:`, `.gitignore` · 레포 설정 · 빌드 설정은 `chore:`를 붙이고 `스토리:` 줄은 쓰지 않는다 — 예: `docs: 처음 받았을 때 절 추가`.
- 태스크 하나는 되도록 커밋 하나다. 나눠도 커밋마다 같은 `[G00-T-000]`을 붙인다 — 자동 검사가 이것으로 태스크를 찾는다.
- `refs #일감번호`는 Redmine 태스크 일감 번호다. 일감은 커밋으로 닫지 않는다(`fixes`를 쓰지 않는다) — 담당이 닫는다.

### 처음 한 번 할 일 (레포 관리자)
- [ ] `develop`을 `main`에서 만든다
- [ ] `main` · `develop` 브랜치 보호 — PR 필수 · 승인 1명 · 자동 검사 통과 · 강제 push 금지
- [ ] PR을 합치는 방식은 merge commit만 남긴다(squash merging · rebase merging을 끈다)
- [ ] `main`은 합칠 수 있는 사람을 팀장 한 명으로 제한한다(ADR-162)
- [ ] 기본 브랜치를 `develop`으로 바꾼다
- [ ] 이미지 워크플로는 `main`의 push에만, 자동 검사 워크플로는 `develop` · `main`으로 가는 PR과 그 push에 건다
- [ ] 팀원 모두에게 쓰기 권한(Write)을 준다. fork하지 않는다

## 이 레포를 고치는 태스크

태스크 `수정 허용` 경로의 첫 폴더로 골랐다(ADR-154). 문서 레포 main 기준이다(2026-12-14). 태스크가 늘거나 경로가 채워지면 이 표를 다시 만든다 — 그때까지는 문서 레포의 `docs/tasks/`가 맞다.

이 레포를 고치는 태스크 파일은 아직 없다. 스토리 담당이 태스크를 나누면 이 표에 더한다.
