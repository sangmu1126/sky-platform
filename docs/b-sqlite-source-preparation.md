# B안 SQLite 소스 준비 단계

현재 SQLite 데이터 준비가 로컬 `DeploymentTools`에 묶여 있어 B안의 임시 워커가 재사용하기 어려웠다. `application.sqlite_preparation`으로 분리하고 기존 에이전트도 같은 함수를 사용한다.

## 구현한 경계

`preflight_sqlite_conversion`은 기존 경로·SQLite 해시·스키마·테이블별 행 수와 함께 생성할 SQL 파일 이름과 SHA-256(`migration`)을 반환한다. 정적 API 준비 결과에도 이 검토 정보가 포함된다. 이때 원본·prepared ZIP은 기존처럼 변경하지 않으며 SQLite 배포 차단을 유지한다.

`SqliteSourcePreparation.prepare(principal, original, conversion, expected_source_digest=...)`는 후속 준비 워커가 사용할 애플리케이션 서비스다.

1. 원본 artifact의 조직 권한과 전체 소스 digest를 확인한다.
2. 기존 SourceArtifactService로 해시가 검증된 소스를 복원한다.
3. 별도 임시 복사본에서 SQLite 해시·스키마·행 수·생성 SQL 해시를 재검사한다.
4. `migrations/0000_sky_sqlite_import.sql`을 작성하고 작업 복사본의 SQLite 파일만 제거한다.
5. 변환된 복사본을 immutable prepared artifact로 저장한다. 원본은 보존한다.
6. `application_conversion_required`, DB 연결 필요, 새 검토 필요 상태를 반환한다. SQL 본문과 행 데이터는 상태에 포함하지 않는다.

같은 입력을 재실행하면 같은 prepared artifact를 얻는다. 로컬 작업 복사본에서 재개할 때는 원본 스냅샷과 SQL의 완전 일치를 다시 검사한다. SQL 수정, 추가 마이그레이션, 행 수 변경, 심볼릭 링크, 원본과 작업 경로 중첩은 거부한다. 기존 로컬 에이전트의 과거 검토는 SQL manifest가 없어도 읽지만 새로운 artifact 준비 서비스는 manifest를 요구한다. 과거 B안 preview는 다시 준비해야 한다.

## 생성 SQL v2와 검사 강화 (2026-12-04)

- **형식 v2**: 첫 줄이 `-- Sky SQLite snapshot v2 <sha256>`이다. INSERT를 테이블당 100행씩 묶고, 값 검증은 값을 다시 적는 `EXCEPT ALL` 대신 행별 SHA-256 다중집합 해시를 PostgreSQL 안에서 비교한다. 행 텍스트는 형식 태그와 문자 길이를 붙여(`N;`, `I<int>;`, `T<len>:<text>;`) 열 경계가 섞이지 않는다. NULL·중복 행·모든 값은 그대로 검증하고 행 순서는 무시한다. 문자 길이 비교 때문에 대상 DB 인코딩은 UTF8이어야 한다. 다른 인코딩(SQL_ASCII 등)에서는 해시가 달라져 적용이 거부된다(안전한 방향). RDS 기본값은 UTF8이다. 같은 64 KiB 제한 안에서 TUG 형태 데이터가 177판에서 1,000행(명목 한도)까지 들어간다.
- **v1과 호환되지 않는다**: 생성 SQL이 바뀌므로 migration SHA-256도 바뀐다. 기존 검토(`conversion["migration"]`)로 준비하면 "SQLite migration differs from review"로 거부되며 새로 검토해야 한다. 이미 v1을 적용한 DB에 다시 준비한 v2를 적용하면 마이그레이터가 checksum drift로 거부한다.
- **트랜잭션 경계 검사**: 정규식 단어 검사를 PostgreSQL 어휘 규칙(표준 문자열, `E''`, 달러 인용, 따옴표 식별자, 중첩 주석)을 따르는 스캐너로 바꿨다. 데이터의 `begin`·`release`·`commit` 같은 단어는 더 이상 거부하지 않는다. 대신 문장 첫 단어 `END`(=COMMIT)·`ABORT`(=ROLLBACK)·`START`·`PREPARE TRANSACTION`을 새로 거부한다. 이전 검사는 이 둘을 놓쳐 실제 PostgreSQL에서 일부만 커밋되거나(`END`), 일부가 롤백됐는데 적용 완료로 기록되는(`ABORT`) 문제가 있었다. Python(`migrations.transaction_control`)과 Node 마이그레이터가 같은 38개 공통 케이스(`tests/fixtures/sql_transaction_control_cases.json`)로 같은 판정을 하고, 마이그레이터와 앱 역할 실행기(`hosted_migrations`)는 파일마다 `SET LOCAL standard_conforming_strings = on`을 먼저 실행한다. 그래서 앞 파일이 문자열 해석 방식을 바꿔 뒤 파일의 `COMMIT`을 리터럴로 위장할 수 없다. 줄바꿈으로 이어진 문자열 조각(`E'a'` 줄바꿈 `'…'`)은 PostgreSQL처럼 이스케이프 모드를 이어 읽는다. 수직 탭은 버전별 공백 규칙 차이 때문에 거부한다.
- **지원 타입과 인덱스 확장**:
  - `REAL`(→ `DOUBLE PRECISION`)과 `BLOB`(→ `BYTEA`)을 옮긴다.
  - 부동소수 리터럴은 최단 왕복 표현(`repr`)을 쓴다.
  - 검증은 텍스트가 아니라 IEEE 754 8바이트(`float8send`)로 비교한다. Python과 PostgreSQL의 부동소수 텍스트 표현이 다르기 때문이다. BLOB은 길이와 hex로 비교한다.
  - 명시적 `CREATE [UNIQUE] INDEX`(일반 컬럼, 오름차순, BINARY 정렬, 비부분)는 데이터 적재 뒤 같은 트랜잭션에서 만든다.
  - 여전히 거부: `NUMERIC`·`VARCHAR(n)` 같은 다른 선언 타입, 기본값, CHECK, 컬럼 UNIQUE 제약, 표현식·부분·내림차순·정렬 규칙 인덱스, 뷰·트리거.
  - SQLite는 정수로 표현 가능한 REAL 값을 정수로 저장하므로 `-0.0`은 원본에서 이미 `0.0`이다.
- **대소문자 식별자**: SQLite는 이름 대소문자를 구분하지 않지만 이전된 PostgreSQL 이름은 원래 대소문자를 유지하므로, 따옴표 없는 앱 SQL(`SELECT displayName FROM Users`)은 실패한다. 이런 이름이 있으면 미리보기에 `postgres_identifier_case_review` 차단과 이름 목록을, 준비 결과에 `postgres_identifier_case_review_required`를 추가한다. `sqlite_conversion` 검토 키 구성은 바꾸지 않았다.

## 아직 연결하지 않은 경계

후속 준비 큐 구현은 b-sqlite-preparation-queue.md를 참고한다. 이 서비스는 승인된 deploy 작업의 소비 루프에는 등록하지 않는다. 현재 승인된 deploy 작업의 소스를 변환하면 승인 digest가 깨지므로 build consumer가 소스를 임의로 수정하도록 연결해서는 안 된다.

후속 작업은 별도 **배포 전 준비 작업**으로 연결해야 한다.

- 별도 준비 작업의 접수·outbox·SQS 전달·소유권·heartbeat·체크포인트는 후속 준비 큐 PR에 구현했다. 운영 큐·IAM 설정과 실제 활성화는 인프라 담당자와 맞춘다.
- 앱 코드를 PostgreSQL로 변환하고 async 호출·의존성·숫자 응답·게임 프로토콜을 검사한다.
- 팀의 DB 할당 결과에 앱·조직·대상 환경·세대·Secret ARN이 일치하도록 연결한다. 비밀번호는 소스나 작업 명령에 넣지 않는다.
- 완성된 소스의 새 계획과 preview를 만들어 재검토·승인한다.
- 승인된 데이터 이전을 별도 실행하고 성공 여부를 확인한 뒤 원격 이미지 빌드·배포를 실행한다.

SQL 작성은 SQL 실행이나 앱 변환 완료를 의미하지 않는다. 운영 DB DDL, 인프라 apply, 워커 활성화, OpenAI 호출은 이번 변경에 포함하지 않는다. 기존 `sqlite_conversion_required` 차단과 built-image executor의 환경변수 차단도 유지한다.

## 검증

원본 보존, 동일 입력 재실행, 검토·작업 파일 변경 거부, 조직 접근 제한, 경로 링크 제한, 기존 SQLite/Cloud SQL 에이전트 호환성, 실제 TUG ZIP의 13개 기록에 대한 artifact 준비를 검사한다. 생성 SQL 실행은 loopback 임시 PostgreSQL에서만 검사하고 트랜잭션을 rollback한다.

