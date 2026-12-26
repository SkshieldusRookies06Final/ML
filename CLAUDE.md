# ml에서 일하는 법

@../Document/깃허브_운영_규칙.md

git · 브랜치 · 커밋 · 올리기 전 검사의 규칙은 위 문서(문서 레포의 `깃허브_운영_규칙.md`)가 정본이다. 설계는 `../Document/docs/spec/`, 태스크의 범위와 수용 기준은 `../Document/docs/tasks/`에서 읽는다.

- `../Document`가 없으면 알리고 멈춘다. 시작할 때 `git -C ../Document fetch` 뒤 `git -C ../Document status -sb`로 뒤처졌는지 보고, 뒤처졌으면 pull하라고 알린다.

## Claude만 지키는 것
- git은 조회만 한다 — `status` · `diff` · `log` · `show` · `fetch`. 커밋 · push · pull · 브랜치 · 병합 · stash · reset · PR은 사람이 한다. 해 달라고 해도 하지 않고, 바뀐 파일 · 검사 결과 · 커밋 메시지 · 칠 명령을 적어 넘긴다.
- `.env*` · `*.pem` · `*.key` · `kubeconfig*` · `*.tfvars` · `*.tfstate`는 읽지 않는다.
- `aws` · `terraform plan/apply/destroy` · `kubectl` · `helm` · `eksctl`은 실행하지 않는다. 명령을 적어 넘긴다.
- Redmine 일감을 만들거나 바꾸지 않는다.
- 태스크 번호를 모르면 묻는다. 정본에 없는 이름 · 값은 짓지 않고 묻는다. 문서끼리 어긋나면 정하지 않고 알린다.
- 돌리지 않은 검사를 통과했다고 하지 않는다. 시험의 기대값을 바꾸거나 skip해서 통과시키지 않는다.
- 결론 먼저, 확인한 것 · 추정 · 확인하지 않은 것을 갈라 보고한다.

## 이 레포만의 것
- ML 서비스는 토픽과 DB를 읽고 쓰지 않는다. 클러스터 안에서 `POST /predict` 계산 API 하나만 연다. 알림 서비스가 그 응답을 `ml_probability`에 저장한다(ADR-177 · ADR-178).
- 요청 · 응답 모양, 주소(`http://ml-service:8000`)는 `../Document/docs/spec/G-36_MLProbability.md`가 정본이다.
- 모델 종류 · 라이브러리는 ML 담당이 정한다. 정해지지 않은 것을 고르지 않고 선택지와 근거를 적어 묻는다.
- `data/` · `models/` · `*.pkl` · `*.joblib`은 올리지 않는다.
- 컴포즈 · 인수 시험 · DB 초기화는 backend 레포 몫이다.

## 검사
운영 규칙 4절의 `ml` 행과 `node seams/check-scope.mjs G00-T-000 origin/develop`.
