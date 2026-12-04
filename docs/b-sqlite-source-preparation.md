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

## Python `sqlite3` 앱의 결정적 변환 (2026-12-05)

`SqliteSourcePreparation.prepare`는 SQL을 준비한 작업 복사본에 `convert_python_sqlite_application`을 적용한다. LLM 없이 같은 입력에 같은 결과를 낸다. 대상은 표준 라이브러리 `sqlite3`만 쓰는 Python 앱이다. 다른 앱(Node 등)과 거부된 앱은 바꾸지 않고, 기존 `postgres_application_conversion_required` 차단을 그대로 둔다.

방식: 쿼리를 다시 쓰지 않는다. 앱의 `import sqlite3` / `from sqlite3 import ...`만 같은 줄에서 `sky_sqlite_compat`으로 바꾼다(줄 번호 유지). 이 모듈(`src/assets/runtime/sky_sqlite_compat.py`)은 psycopg로 libpq 표준 `PG*` 환경변수(Sky가 바인딩한 DB)에 접속하고 sqlite3 API를 흉내 낸다. SQLite 파일 경로는 무시한다.

- 유지하는 sqlite3 동작: `?`·`:name` 매개변수, `with conn:`(커밋/롤백, 연결 유지), `isolation_level = None` 자동 커밋, `Row`(인덱스·대소문자 무시 이름·`keys()`·`dict(row)`), 단일 정수 키 테이블의 `lastrowid`(검토된 스키마로 `RETURNING`), `executescript`, `sqlite3.IntegrityError` 등 예외 이름, `sum()` 결과를 int/float로(PostgreSQL NUMERIC → SQLite 숫자).
- 번역하는 방언: `INSERT OR IGNORE` → `ON CONFLICT DO NOTHING`, `IFNULL` → `COALESCE`, `LIKE` → `ILIKE`(SQLite LIKE는 ASCII 대소문자 무시), `TRUE`/`FALSE` → 1/0, `datetime('now')`·`CURRENT_TIMESTAMP` 등 → UTC 텍스트, `CREATE TABLE`의 `INTEGER PRIMARY KEY [AUTOINCREMENT]` → identity와 타입 이름, 일부 `PRAGMA`(foreign_keys, journal_mode 등)는 무시, `BEGIN`/`COMMIT`/`ROLLBACK` 문은 연결 메서드로.
- 그 밖은 실행하지 않고 `NotSupportedError`: `INSERT OR REPLACE`/`REPLACE INTO`(충돌 대상 필요), `strftime` 등 SQLite 전용 함수, `GLOB`/`REGEXP`, `LIMIT a, b`, 번호 매개변수 `?NNN`, 그 밖의 `PRAGMA`.
- 변환기는 실행 전에 거부한다(파일:줄 포함): 모든 **리터럴 SQL**(execute/executemany/executescript의 첫 인자, 모듈 상수, 문자열 덧셈)을 같은 번역기로 검사, 큰따옴표로 쓴 문자열(스키마에 없는 이름), sqlite 전용 API(`create_function`, `create_collation`, `set_authorizer`, 확장 로드, `iterdump`, `total_changes`, `text_factory` 등), 메모리 DB, `detect_types`, 여러 SQLite 파일, ORM·비동기 드라이버(SQLAlchemy, aiosqlite 등), `requirements.txt`가 아닌 의존성 파일.
- f-string 등 동적 SQL은 실행 시 번역되지만 미리 증명할 수 없어 `review` 목록에 남긴다.
- 결과: `requirements.txt`에 `psycopg[binary]>=3.2,<4`를 추가하고, 호환 모듈을 루트와 변환된 모듈의 디렉터리마다 둔다(스크립트 실행 시 `sys.path[0]`). 차단은 `postgres_application_conversion_review_required`로 바뀐다. **새 검토가 여전히 필요하다**(`requires_new_review: True`). 상태 값(`application_conversion_required`)은 소비자 호환을 위해 그대로 둔다.
- 알려진 차이: SQLite 타입 친화성은 흉내 내지 않는다. TEXT 컬럼과 int 매개변수 비교는 오류가 난다. `avg()`처럼 정수로 떨어지는 NUMERIC은 int로 온다.
- 검증: `tests/contract/test_python_sqlite_conversion.py`가 같은 예제 앱(`tests/fixtures/python_sqlite_app`)을 SQLite 원본과 변환 후 PostgreSQL에서 실행해 출력 JSON이 같음을 확인한다(이관된 행, identity 이어짐, 대소문자 무시 검색, 중복 키 예외, 자동 커밋 포함). 준비 단계는 SQLite 파일을 지우므로 변환본의 답은 PostgreSQL에서만 나올 수 있다.

## Node 앱의 결정적 변환 (`better-sqlite3`, `node:sqlite`, `sqlite3`)

Python 변환이 해당하지 않으면 `convert_node_sqlite_application`을 적용한다. 방식은 같다. 모듈 지정자(`require('better-sqlite3')`, ESM `import ... from 'node:sqlite'` 등)만 루트의 진입 파일(`sky-better-sqlite3.cjs`, `sky-node-sqlite.cjs`, `sky-sqlite3.cjs`)로 바꾼다. 진입 파일은 공통 모듈 `sky-sqlite-compat.cjs`(`src/assets/runtime`)를 쓴다.

- **동기 드라이버는 동기로 유지**: better-sqlite3와 node:sqlite는 동기 API다. 워커 스레드가 PostgreSQL 연결 하나를 갖고, 호출한 쪽은 `Atomics.wait`로 답을 기다린다. 원래 드라이버도 쿼리 동안 이벤트 루프를 막으므로 의미는 같고, 쿼리마다 네트워크 왕복만큼 느려진다. sqlite3(콜백 API)는 같은 연결 위에서 순서대로 실행하고 콜백을 비동기로 부른다(`this.lastID`, `this.changes` 포함).
- **유지하는 동작**: `?`·`:name`·`@name`·`$name` 매개변수(위치 배열·펼친 값·객체), `lastInsertRowid`/`lastID`(정수 키 테이블은 검토된 스키마로 `RETURNING`), better-sqlite3 `transaction()`(중첩은 SAVEPOINT), `pluck()`·`raw()`·`bind()`, `exec()`의 `BEGIN`/`COMMIT`, 드라이버별 오류 코드(`SQLITE_CONSTRAINT_PRIMARYKEY`, node:sqlite `ERR_SQLITE_ERROR` + `errcode`, sqlite3 `SQLITE_CONSTRAINT`). bigint·numeric 결과는 숫자로, 날짜 타입은 텍스트로 돌려준다.
- **번역기**: Python 번역기를 JS로 옮겼다(`$1` 자리표시자). 두 번역기는 `tests/unit/test_sqlite_compat_parity.py`에서 같은 말뭉치로 PostgreSQL 텍스트·매개변수 순서·종류·거부 메시지가 같은지 비교한다. 로컬에서 9만 문장 불일치 0을 확인했다. 정규식 문자 클래스는 두 언어 모두 ASCII로 고정했다.
- **연결 규칙**: Sky의 다른 PostgreSQL 런타임과 같다. `PG*` 환경, `PGSSLROOTCERT`로 `verify-full`(호스트 이름 검사 포함). `PGSSLMODE=disable`은 루프백 주소에서만 허용한다. 설정 오류나 `pg` 누락은 기다리지 않고 바로 오류가 된다.
- **변환 전 거부(파일:줄)**: 리터럴 SQL(prepare/exec/run/get/all/each/pragma)의 미지원 방언, SQLite 전용 API(`function`, `aggregate`, `loadExtension`, `backup`, better-sqlite3 `serialize()`, `table`, `safeIntegers` 등), `:memory:`·읽기 전용 DB, 여러 DB 파일, TypeScript 소스, ORM·다른 드라이버(knex, sequelize, prisma, drizzle, `sqlite` 래퍼 등), `package.json` 없음. 템플릿 리터럴의 동적 SQL은 `review`에 남긴다.
- **의존성**: `package.json`에 `pg@^8.16.3`을 추가한다. `package-lock.json`이 있으면 차단 `dependency_lock_update_required`를 붙인다(lock을 설치 스크립트 없이 다시 만들어야 함).
- **검증**: `tests/contract/test_node_sqlite_conversion.py`가 node:sqlite 원본을 SQLite에서 실행한 답과, 세 드라이버 앱을 각각 변환해 새 PostgreSQL에서 실행한 답이 같음을 확인한다. CI는 `pg@8.16.3`을 설치 스크립트 없이 임시 디렉터리에 받아 이 테스트를 실행한다.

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

