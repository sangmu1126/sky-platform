# 환경 이전: 논리복제 연속 동기화 프로필

기존 환경 이전(AWS ↔ Linux VM PostgreSQL)은 **쓰기 중지 후 전체 복사** 방식이다. 원본을 잠그고 모든 테이블을 COPY한 뒤 해시를 비교하므로, 쓰기 중지 시간이 데이터 크기에 비례한다. 이 프로필은 PostgreSQL 논리복제로 대량 복사와 이후 변경을 **원본이 계속 쓰기를 받는 동안** 옮기고, 마지막 쓰기 중지에서는 남은 변경만 소진·검증한다.

무중단 이전이 아니다. 전환 순간에는 여전히 단일 writer를 위한 짧은 쓰기 중지가 있고, 그 시간은 등록된 `write_pause_budget_seconds` 안에서 끝나야 한다. 결과에는 `availability_mode: bounded_write_pause`와 `continuous_sync: true`가 함께 기록된다.

## 승인 단위

- `MigrationSafetyPolicy(method="cdc")`인 `RegisteredDatabaseTransfer`만 이 프로필을 쓴다. 문서 프로필은 `registered_postgres_logical_replication_v1`이고 방식이 `plan_id`에 포함되므로, 쓰기 중지로 승인된 등록을 워커가 연속 동기화로 바꾸거나 그 반대로 바꿀 수 없다. 기존 `write_freeze` 등록의 `plan_id`는 바뀌지 않는다.
- 0초 쓰기 중지와 손실 허용(RPO > 0)은 두 방식 모두 거부한다.
- 스냅샷 transport는 CDC 등록의 정방향 복사·동기화를 효과 전에 거부한다. 논리복제 transport는 CDC 등록만 받는다. 전환 흐름과 워커 효과는 transport의 `continuous_sync`가 승인된 방식과 다르면 복사 전에 거부한다.
- 기존 DBM(AWS 공유 → 전용 승격) 검토의 `continuous_sync_not_implemented` 차단은 유지한다. 그 실행기는 CDC를 지원하지 않는다.

## 구성 요소

| 소스 | 역할 |
| --- | --- |
| `src/adapters/database/logical_replication.py` | 사전 검사, 발행·슬롯·구독 생성, 상태, 초기 동기화 대기, 배리어, 멱등 정리 |
| `src/adapters/database/logical_relay.py`, `pgoutput.py` | 구독 없이 워커가 슬롯을 디코딩해 반영하는 추종(정확히 한 번), pgoutput v1 해석 |
| `src/adapters/database/incremental_verification.py` | 추적 슬롯과 온라인 해시로 배리어에서 바뀐 청크만 검증 |
| `src/application/replication_observation.py`, `src/interfaces/replication_observer.py` | 정기 `maintain()`(relay 펌프·슬롯 상태·추종 종료 권고)과 Prometheus `/metrics` |
| `src/adapters/database/logical_environment_transfer.py` | 등록·TLS·소유권 검증을 기존 `PostgresEnvironmentTransfer`에 위임하고 `copy`/`refresh` 계약 제공 |
| `src/application/environment_cutover.py` | 방식별 기준선 범위와 `continuous_sync` 기록 |
| `src/application/environment_execution_effect.py` | 워커 효과에서 방식별 기준선(스트리밍·소진) 검증 |
| `src/adapters/database/environment_runtime_composer.py`, `environment_execution_runtime.py`, `adapters/runtime/environment_secrets.py` | CDC 경로 등록·복제 Secret·논리 transport 조립(방식과 불일치하면 거부) |

## 사전 조건

원본(발행자)
- `wal_level = logical`. RDS는 파라미터 그룹 `rds.logical_replication = 1`과 재부팅이 필요하다.
- Sky 원본 연결 역할: 테이블 소유자(발행 생성) + `REPLICATION`(RDS는 `rds_replication`), 빈 복제 슬롯 1개.
- 구독용 전용 역할: `LOGIN REPLICATION`, 해당 DB `CONNECT`, `public` `USAGE`, 발행 테이블 `SELECT`. 사전 검사가 이 역할의 권한을 확인한다.
- **구독 자격 증명은 `passfile`을 권장한다.** 대상 서버 파일시스템에 libpq 비밀번호 파일을 두고 `PublisherConnection(password=None, passfile=...)` 또는 조립 경로의 `target_server_passfile`을 쓴다.
  - 비밀번호를 연결 문자열에 넣으면 구독을 지울 때까지 대상 카탈로그(`pg_subscription`)에 저장된다.
  - **`CREATE SUBSCRIPTION`이 실패하면 기본 `log_min_error_statement` 설정에 따라 문장과 비밀번호가 대상 서버 로그에 남는다.** 라이브 스모크에서 실제로 확인했다. `passfile` 방식은 SQL과 로그 어디에도 비밀번호가 나타나지 않았다.
  - RDS처럼 서버 파일을 둘 수 없는 구독자에서만 비밀번호 방식을 쓰고, 그 서버의 로그 접근을 제한한다.
- pg_hba가 대상 서버의 접속을 허용해야 한다. 논리복제 접속은 일반 DB 항목과 맞춰진다.

대상(구독자)
- 원본과 같은 스키마의 **빈** 테이블. 스키마는 이전 전에 마이그레이션으로 만든다.
- Sky 대상 연결 역할: 슈퍼유저 또는 `pg_create_subscription`.
- 원본 CA 파일이 대상 **서버 파일시스템**에 있어야 한다. 구독 연결은 항상 `sslmode=verify-full`이다.

공통 범위: PostgreSQL 15+, 모든 테이블에 기본 키.

크기 한도와 청크 검증:
- 100,000행 이하 테이블은 기존 `_digest`와 같은 해시를 쓴다. 그래서 스냅샷 역방향 복구와 호환된다.
- 그보다 큰 테이블은 **기본 키 범위 청크**로 검증한다.
  1. 원본에서 정확한 행 수를 센 뒤, 기본 키 순서로 10만 행마다 분할점을 뽑는다.
  2. 양쪽 서버가 같은 분할점으로 청크 해시를 여러 연결(기본 4개)에서 병렬로 계산한다.
  3. 청크 안의 행은 기본 키 순서로 잇는다. 텍스트 키는 `COLLATE "C"`로 정렬하므로 서버 로캘이 달라도 같다.
  - 메모리는 청크 하나로 제한되고, PostgreSQL 1 GB 값 한도에 걸리지 않는다. 이 해시는 `_digest`와 형식이 달라, 큰 테이블의 복귀에는 추종이 필요하다.
- 행 상한은 CDC 경로에서만 올렸다. 논리복제 transport는 `max_rows`(조립 경로 기본 100만, 최대 1,000만)를 받고, 워커 효과는 CDC 기준선에 1,000만 행까지 허용한다. 감싸는 스냅샷 transport와 쓰기 중지 경로의 상한(100,000행, 64 MiB)은 그대로다.
- 실측(로컬, 호스트 부하 평균 13~20):
  - 30만 행: 쓰기 중지 2.42초(검증 1.68초)
  - 95만 행: 쓰기 중지 14.1초(검증 10.9초). 초기 온라인 복사는 13초였다.
  - 검증은 여전히 데이터 크기에 비례한다. 부하가 낮을 때의 수치는 재지 않았다. 기본 키가 없는 테이블을 발행하면 **원본 앱의 UPDATE/DELETE가 오류**가 나므로 사전 검사에서 거부한다.

### 스키마 프로필 (`replication_schema.py`)

스냅샷 경로는 테이블을 직접 복사하므로 프로필이 좁다(기본값·외래 키·보조 인덱스·길이 지정 타입·serial 불가). 논리복제는 앱 마이그레이션이 만든 대상 스키마에 행 변경만 적용하므로, Sky는 카탈로그로 **양쪽 스키마가 같은지만 증명**하고 아무것도 만들지 않는다.

- 허용: `public`의 기본 키 있는 테이블, 내장 타입(길이 지정·배열 포함), 기본값, CHECK·UNIQUE·FOREIGN KEY(`public` 안), 보조 인덱스, identity·serial(컬럼 소유) 시퀀스, 일반 뷰
- 거부: 사용자 정의 타입·도메인·enum, 사용자 트리거, 규칙, RLS, 파티션·상속·unlogged·외부 테이블, 머티리얼라이즈드 뷰, 독립 시퀀스, `public` 함수, plpgsql 외 확장, 다른 앱 스키마
- 비교 대상: 컬럼(이름·`format_type`·NOT NULL·기본값 식·identity·generated·collation), 제약(`pg_get_constraintdef`), 인덱스(`pg_get_indexdef`), 뷰 정의. 하나라도 다르면 사전 검사가 거부한다.
- 시퀀스: 배리어에서 identity와 serial을 모두 원본의 다음 값으로 맞춘다(증가 1만 지원).
- 스키마 해시는 스냅샷 프로필 안의 스키마이면 기존 해시와 같다. 그래서 그런 스키마는 추종 없이도 스냅샷 역방향 복구가 된다. 넓은 프로필 스키마의 복귀는 **추종이 있어야** 한다. 스냅샷 복구는 거부되며, 계약 테스트로 확인했다.

## 흐름

1. `copy`: 사전 검사 → 원본에 발행과 슬롯(`pgoutput`)을 Sky가 직접 만들고 → 대상에 `create_slot=false`, `copy_data=true` 구독. 모든 테이블이 `r`(ready)가 될 때까지 기다린다. 기준선 범위는 `logical_replication_streaming`이다.
2. `promote`(기존 `DatabaseCutover` 순서 그대로): 트래픽 차단 → 원본 펜스 → 대상 펜스 → **배리어** → 대상 활성화 → 확인 → 대상 쓰기 허용 → 재개.
3. 배리어:
   1. 원본 `pg_current_wal_lsn()`을 배리어 LSN으로 기록하고 슬롯의 `confirmed_flush_lsn`을 짧게(시도당 2초, 4초…) 기다린다. 펜스 후 원본이 한가하면 펜스의 권한 변경 같은 비복제 WAL은 구독자의 keepalive(최대 약 30초)에야 확인된다. 그래서 LSN만 기다리지 않는다.
   2. 구독을 `DISABLE`하고 apply 워커가 끝날 때까지 기다린다. 비교 뒤에 늦은 변경이 반영되는 일을 막기 위해서다.
   3. 양쪽 테이블 해시를 **각 서버 안에서 동시에** 계산해 비교한다. 해시는 기존 `_digest`와 같은 값이다.
   4. 시퀀스를 원본 위치로 다시 맞춘다. 논리복제는 시퀀스를 옮기지 않는다.
   5. 구독 → 슬롯 → 발행 순서로 제거한다.

   판정은 LSN 계산이 아니라 해시 일치로 한다. LSN이 확인되지 않은 상태에서 해시가 다르면 반영을 재개해 다시 기다린 뒤 비교한다. LSN이 확인됐는데도 다르면 실패한다. 결과 범위는 `logical_replication_drained`이다.
4. `rollback`: 추종이 없으면 기존 스냅샷 역방향 복구를 그대로 쓴다. 소진 기준선의 해시 형식이 같아서, 이전 원본이 배리어 이후 바뀌지 않았을 때만 덮어쓴다.

### 추종(follow): 대기 DB를 계속 최신으로 유지

반대 방향 발행자 경로(`follow_publisher`, 원본 서버가 대상 서버에 접속하는 방법)와 별도 이름(`follow_name`)을 등록하면 다음과 같이 동작한다.

| 호출 | 입력 기준선 | 동작 | 결과 기준선 |
| --- | --- | --- | --- |
| `promote`의 최종 동기화 | `logical_replication_streaming` | 정방향 배리어 → 양쪽이 차단·일치한 순간 역방향 구독(`copy_data=false`) 시작 | `logical_replication_drained` (`replication.follow`=역방향 이름) |
| `rollback`의 역방향 동기화 | 위 소진 기준선 | 역방향 배리어 → 정방향 추종 시작 | `logical_replication_reverse_drained` |
| 재이전의 "초기 복사" | 위 역방향 소진 기준선 | 이미 흐르는 정방향 추종을 스트림으로 채택한다. 효과는 없다. | `logical_replication_streaming` |

복귀와 재이전 모두 짧은 배리어로 끝나고, 스냅샷 전체 복사가 필요 없다. 추종이 도는 동안에는 현재 주 DB에 슬롯이 남아 WAL을 붙잡으므로, 복구 기간(`source_retention_seconds`)이 끝나면 `retire_follow()`로 제거한다. 대기 DB는 앱 쓰기 ACL이 차단된 상태로 구독만 반영한다.

### 워커 relay 추종 (AWS→VM 이전의 역방향, `logical_relay.py`)

네이티브 추종은 **구독자 서버**가 발행자에 접속하고, 발행자 CA 파일을 구독자 서버 파일시스템에 둬야 한다. AWS→VM 이전 뒤의 역방향(VM이 주 DB, RDS가 대기)에서는 둘 다 어렵다. RDS가 사설 VM에 닿는 경로가 보통 없고, RDS에는 파일을 둘 수 없다. relay는 같은 발행과 `pgoutput` 슬롯을 VM에 두되, **이미 양쪽 DB에 접속하는 Sky 워커**가 SQL 인터페이스(`pg_logical_slot_peek_binary_changes`)로 슬롯을 디코딩해 RDS에 직접 반영한다. RDS에서 VM으로 가는 네트워크도, RDS 쪽 CA 파일도 필요 없다.

- 등록: `RegisteredContinuousSyncRoute.relay_follow_name`(`sky_lr_<16 hex>`, 정방향 이름과 달라야 함). 값이 있을 때만 조립 문서에 들어가므로, 이 값이 없는 기존 CDC 등록의 `composition_ref`는 바뀌지 않는다. 추종이 생기므로 큰 데이터·넓은 스키마도 이전할 수 있다(청크 검증 허용).
- **정확히 한 번 반영**:
  1. RDS에 같은 이름의 빈 "표시 발행"을 만들고, 그 주석 `sky-relay-v1 lsn=<커밋 LSN>`에 마지막으로 반영한 원본 커밋을 적는다. 이 주석은 반영한 행과 **같은 RDS 트랜잭션**에서 바뀐다.
  2. VM 슬롯은 RDS 커밋 뒤에만 전진시킨다(`pg_replication_slot_advance`). 그 사이에 워커가 죽으면 같은 트랜잭션들을 다시 디코딩하지만, 커밋 LSN이 표시값 이하라 건너뛴다(계약 테스트로 확인: 재실행 시 반영 0건).
  3. 여러 워커가 동시에 돌면 RDS 권고 잠금으로 직렬화한다.
  - 표시 발행은 스키마 객체가 아니라 인벤토리·스키마 해시에 영향이 없다. RDS 역할에 필요한 권한(DB `CREATE`)은 정방향 발행 생성에 이미 필요한 것과 같다.
- **어긋남은 멈춘다**: UPDATE/DELETE가 정확히 1행을 찾지 못하면(누군가 펜스를 우회해 대기 DB에 썼음) 그 회차 전체를 롤백하고 멈춘다. 네이티브 반영은 이 경우 로그만 남기고 넘어간다.
- 반영: 파이프라인 모드, 테이블·컬럼 조합마다 같은 쿼리 문자열(서버가 준비된 계획을 재사용). 값은 발행자 출력 함수의 텍스트를 구독자 입력 함수로 넘기므로 양쪽 세션의 날짜·간격·부동소수·bytea 형식을 고정한다. 키를 바꾸지 않은 UPDATE는 키 컬럼을 다시 쓰지 않는다(`GENERATED ALWAYS` identity 보호). 재전송되지 않은 TOAST 값은 그대로 둔다.
- relay는 누군가 펌프해야 움직인다. 정기 관측(`maintain()`, 아래)이 주기적으로 펌프하고, 복귀(`rollback`) 직전 쓰기 중지 예산 **밖에서** 밀린 변경을 먼저 반영한다(`prepare_write_pause(reverse=True)`). 그래서 복귀 배리어는 펜스 이후 꼬리만 반영한다. 배리어는 정확한 LSN까지 디코딩하므로 keepalive 대기가 없다.
- 한계: 초기 복사 없음(배리어 직후 추종 전용). 새 테이블은 원본에서 잠근 채 비어 있음을 확인하고 발행에 추가한다(행이 있으면 거부). 추종 중 테이블 삭제는 그 테이블의 남은 변경이 있으면 실패한다. 양쪽 UTF8.
- 처리량(로컬, 고부하): 5,200건 변경 약 4.8초(초당 약 1,080건).
- 실제 RDS에서 표시 발행 생성·주석 갱신·반영과 배리어를 확인했다(아래 "실제 Amazon RDS 검증").

### 증분 검증 (`incremental_verification.py`)

배리어 검증은 원래 데이터 크기에 비례했다. 이제 쓰기 중지 **전**(온라인)에 한 번 전체 해시를 계산해 두고, 배리어에서는 그 뒤 바뀐 것만 다시 확인한다.

1. `prepare_write_pause()`(승격·복귀 모두, 쓰기 중지 예산 밖): 원본과 대상에 추적 슬롯(`<이름>_v`)을 만들고, **그 뒤에** 테이블과 기본 키 청크(1만 행 단위)의 해시를 양쪽에서 계산한다.
2. 배리어: 두 추적 슬롯을 소비해 바뀐 키를 모은다. 청크로 나뉜 테이블마다 두 가지 정확한 방법 중 싼 쪽을 고른다.
   - **청크 다시 계산**: 바뀐 키가 속한 청크만 양쪽에서 다시 해시한다. 쓰기가 몰릴 때(최근 행 등) 싸다.
   - **키 단위 비교**: 바뀐 키의 행만 양쪽에서 기본 키 인덱스로 찾아 해시를 비교한다. 나머지 행은 온라인 청크 해시가 덮는다(그때 같았고 그 뒤 바뀌지 않음). 적은 키가 여러 청크에 흩어질 때 싸다.
   - 바뀐 키가 5만 개를 넘거나 TRUNCATE가 있으면 청크를 다시 계산한다. 온라인 해시가 서로 달랐던 청크는 항상 다시 계산한다.

정확성: 대상 추적 슬롯은 복제가 반영한 행뿐 아니라 **복제를 우회한 쓰기(삭제 포함)**도 본다. 그래서 어떤 슬롯도 보고하지 않은 행은 온라인 해시 이후 양쪽 모두 바뀌지 않았고, 그때 같았으므로 지금도 같다. 청크 경로의 결과는 같은 경계의 전체 해시와 같은 값이다. 키 경로의 테이블 해시는 내용 해시가 아니라 검증 영수증(`sky-incremental-v1`: 온라인 청크 해시와 바뀐 행 해시)이다. 계약 테스트로 두 경로, 전체 해시와의 일치, 대상만 지운 행 검출을 확인한다.

- 조건: 양쪽 `wal_level=logical`, 슬롯 생성 권한, 빈 슬롯 1개. 하나라도 없으면 이유와 함께 기존 전체 검증으로 돌아간다. 청크 해시는 스냅샷 경로의 형식이 아니므로 **추종이 있을 때만** 켠다. 추종이 없으면 데이터가 작아(9만 행 이하) 전체 검증도 빠르다.
- 증거: `phases.verification`에 방식, 다시 계산한 청크·테이블 수, 재사용한 청크 수, 키 단위로 비교한 테이블·키 수, 정리한 추적 객체를 남긴다. `replication_removed`는 그대로(구독·슬롯·발행)다.
- 실측(`tests/live/bench_incremental_verification.py`, 95만 행, 펜스 전 쓰기 2,000건, 부하 평균 15~18):

  | 방식 | 쓰기 패턴 | 쓰기 중지 | 고른 경로 |
  | --- | --- | --- | --- |
  | 전체 | 최근 행 갱신 + 추가 | 27.5초 | 전체 해시 |
  | 증분 | 최근 행 갱신 + 추가 | **1.9초** | 95개 중 1개 청크 다시 계산 |
  | 증분 | 전체에 고르게 흩어진 갱신 | **2.2초** | 키 2,000개 비교 |

  온라인 해시는 쓰기 중지 밖에서 11~20초 걸렸다. 키 단위 비교 이전에는 흩어진 쓰기에서 29.5초였다.

### 정기 관측 (`replication_observation.py`, 워커 `--mode environment-replication-observer`)

- 같은 운영자 고정 매니페스트(`--environment-execution-config`)에서 CDC 등록만 골라, 각 등록의 런타임을 열고 `maintain()`을 호출한다: relay 추종 펌프 → 방향별 슬롯 상태 → 추종 종료 권고. 컷오버 단계는 기록하지 않고(저널 호출 거부), 아무것도 종료·삭제하지 않는다.
- `/metrics`(기본 `127.0.0.1:9109`, `--metrics-host`/`--metrics-port`)로 Prometheus 지표를 낸다: `sky_replication_observation_up`, `..._last_success_timestamp_seconds`, `sky_replication_slot_{present,active,retained_bytes,lag_bytes,risk}`, `sky_replication_follow_age_seconds`, `sky_replication_follow_retire_due`, `sky_replication_relay_last_pass_transactions`. 실패는 예외 클래스 이름만 남긴다(드라이버 메시지에 호스트·역할·SQL이 들어갈 수 있음).
- 알림(`ops/monitoring/prometheus/alerts.yml`, promtool 테스트 포함): 관측기 다운(critical), 관측 실패 5분, 관측 정체 5분, 슬롯 critical 1분, 슬롯 warning 15분, **추종 종료 권고 10분**. 스크레이프 대상은 `replication-targets/*.json`(file_sd)에 관측기가 실제로 도는 곳만 추가한다. 파일이 없으면 시계열도 알림도 없다.
- `--once`는 한 번 관측하고 JSON 한 줄씩 출력한 뒤, 실패한 등록이 있으면 종료 코드 1로 끝난다.

## 복구 가능성 검사 (추종이 없을 때)

추종이 없으면 복귀는 스냅샷 역방향 복구에 의존한다. 그런데 스냅샷 경로는 좁은 스키마 프로필, 100,000행·64 MiB 한도, `_digest` 형식의 청크 아닌 해시만 다룰 수 있다. 그래서 `check_recoverable()`(읽기 전용)이 다음 두 시점에 이 조건을 확인하고, 맞지 않으면 "register a follow route"로 거부한다.
- `copy()` 시작 전
- `EnvironmentDatabaseCutover.promote()`의 쓰기 중지 예산이 시작되기 전. 이때는 펜스나 트래픽 차단이 아직 없다.

추종이 없는 transport는 청크 검증 자체를 허용하지 않는다. 검사 이후 쓰기가 계속돼 테이블이 한도를 넘으면, 배리어가 반영을 멈추기 전에 거부한다. 그래서 검사에는 10% 여유를 둔다. CDC transport에 이 검사 메서드가 없으면 전환을 거부한다. 확장 스키마나 큰 데이터는 추종을 등록해야 한다. AWS/VM 조립에서는 `relay_follow_name`을 등록하면 이 제한이 풀린다(위 워커 relay 추종).

TUG 게임 작업 워커(`environment_jobs`)는 쓰기 중지 전용이라, CDC 등록은 외부 효과 전에 거부한다. CDC는 등록된 환경 효과 경로로 실행한다.

## 실패와 정리

- 시작 단계 실패는 자동 정리한다(잘못된 비밀번호로 시작 실패 후 슬롯·발행 0개를 확인).
- 배리어가 실패하면 그 방향의 복제를 정리하고 "스냅샷 복사로 조정하라"는 안내를 오류에 붙인다. 워커 효과에서 복사 이후 실패하면 실행권(guard)을 다시 확인한 뒤 정리한다. 실행권을 잃었다면 정리하지 않는다. 같은 이름으로 새 워커가 스트리밍 중일 수 있기 때문이다. 이 경우 운영자가 조정한다. 정리는 멱등이다.
- 이전 전체 행 수가 등록 한도를 넘으면 사전 검사에서 거부한다(배리어에서도 다시 확인). 행 수는 적지만 바이트가 큰 테이블은 청크 검증으로 보낸다(추종이 있을 때).
- **남은 복제 슬롯은 원본 WAL을 계속 붙잡아 디스크를 채운다.** 실패 작업을 보류할 때도 슬롯 유무를 먼저 확인한다.
- `health()`(읽기 전용)는 Sky 소유 슬롯마다 활성 여부, `wal_status`, 보유 WAL(`restart_lsn` 기준), 지연 바이트, `safe_wal_size`를 보고한다. 판정은 다음과 같고, 아무것도 지우거나 다시 만들지 않는다.
  - `warning`: 구독자 미연결이거나 보유량이 기준(기본 1 GiB)을 넘음
  - `critical`: `wal_status`가 `unreserved`/`lost`
- 사전 검사는 원본 `max_slot_wal_keep_size`가 무제한(-1)이면 경고를 반환한다. 운영에서는 한도를 두고, 정기 관측(위)의 슬롯 알림을 켠다. relay 슬롯은 펌프할 때만 활성이므로 "미연결"로 경고하지 않고, 한가한 회차마다 확인 위치를 현재 WAL로 옮겨 WAL을 붙잡지 않는다.
- 복제 중 스키마가 바뀌면 배리어를 거부한다. 논리복제는 DDL을 옮기지 않는다.

### 스트리밍·추종 중 앱 마이그레이션

추종은 오래 돌기 때문에 그 사이 앱 배포가 마이그레이션을 실행할 수 있다. 절차는 다음과 같다.

1. **대상(구독자) 먼저**, 그다음 원본에 같은 DDL을 적용한다. 원본에만 컬럼이 있으면 그 값을 실은 행이 구독자에서 반영되지 못한다.
2. `adopt_schema_change(transfer, expected_destination=현재 기준선)`을 호출한다.
   - 양쪽 스키마가 다시 같은지 확인한다. 다르면 거부한다.
   - 새 테이블을 발행에 추가하고 구독을 `REFRESH PUBLICATION WITH (copy_data = true)`로 갱신한다. 새 대상 테이블은 비어 있어야 한다.
   - 새 스키마 해시로 갱신한 기준선을 돌려준다.
3. 호출자는 돌려받은 기준선을 이전 것 대신 저장한다. 이전 기준선으로 배리어를 실행하면 스키마 변경으로 거부된다.

정방향 스트림(`streaming`), 역방향 추종(`drained`의 `follow`), 정방향 추종(`reverse_drained`) 중 지금 돌고 있는 복제를 골라 적용한다. 새 테이블에는 구독용 역할의 SELECT 권한이 필요하다.

## 검증 (로컬 Docker PostgreSQL 17, 2026-12-04)

- `tests/live/smoke_logical_replication.py`: 별도 서버 2대, TLS `verify-full`, 이벤트 약 8만 행. 앱 쓰기 중 온라인 초기 동기화 2.2–3.5초. 쓰기 중지는 처음 5.2초에서 서버 측 병렬 해시 적용 후 1.46초로 줄었다(따라잡기 0.26 / 반영 중지 0.03 / 검증 0.92 / 시퀀스 0.07초). 남은 시간 대부분은 데이터 크기에 비례하는 검증이다. 기본 키 없는 테이블, 비어 있지 않은 대상, `wal_level=replica`, 시작 실패 후 잔여물을 모두 확인했다.
- `tests/contract/test_logical_environment_transfer.py`(`tests/live/tls_postgres_pair.py`로 TLS 쌍 기동): 스트리밍 → 배리어 → 스냅샷 역방향 복구, 프로필 혼용 거부, 스키마 변경 거부, 그리고 **실제 ACL 펜스와 `EnvironmentDatabaseCutover`로 승격·복귀**하며 동시 쓰기와 대상 신규 쓰기를 보존했다.
- 서버 측 해시가 지원 타입 14종에서 클라이언트 `_digest`와 같은 값을 내는지 실제 PostgreSQL에서 검사한다.

- 같은 TLS 쌍, 같은 데이터로 쓰기 중지 구간을 비교했다(`scores` 2열 테이블):

  | 행 수 | 스냅샷 최종 동기화 | 논리복제 배리어(+역방향 추종 시작) | 스냅샷 복귀 | 추종 복귀 |
  | --- | --- | --- | --- | --- |
  | 50,000 | 1.38초 | 0.74초 | 1.15초 | 0.50초 |
  | 95,000 | 2.57초 | 0.72초 | 2.63초 | 0.53초 |

  스냅샷은 행 수에 비례해 늘고, 논리복제는 검증 단계(0.18→0.29초)만 늘었다. 온라인 초기 복사는 0.55–0.61초였다.
- 추종 왕복(이전 → 대상 쓰기가 이전 원본에 반영 → 복귀 → 원본 쓰기가 대상에 반영 → 재이전 → 추종 종료 후 양쪽 슬롯·구독 0)을 실제 ACL 펜스로 검증했다.

- 내구 시험 `tests/live/soak_logical_follow.py`(TLS 쌍, 실제 ACL 펜스, 현재 주 DB를 따라가며 계속 쓰는 앱): 최종 코드로 200회 왕복(전환 400회) 동안 확인된 쓰기 61,481건 유실 0건. 쓰기 중지는 중앙값 0.24초, 최대 0.70초(부하 평균 약 8.5)였다. 그 전 50회 왕복에서는 확인된 쓰기 14,679건 유실 0건. 그 전 25회 왕복에서는 확인된 쓰기 7,734건 유실 0건. 차단된 쓰기 460회는 재시도했고 확인된 쓰기로 세지 않았다. 쓰기 중지는 이전 중앙값 0.19초·최대 0.32초, 복귀 중앙값 0.19초·최대 0.30초였다. 종료 후 양쪽 서버의 슬롯·구독·발행은 0개였다.

수치는 이 Mac의 Docker에서 잰 값이다. 운영 환경 성능이나 SLA가 아니다. 호스트 부하에 따라 크게 달라진다. 다른 작업 때문에 부하 평균이 17~20일 때는 같은 스모크의 쓰기 중지가 0.88초에서 3.11초로, 10회 왕복 내구 시험 중앙값이 0.19초에서 0.72초로 늘었다. 유실은 두 경우 모두 0이었다.

## 실제 Amazon RDS 검증 (2026-12-05)

`tests/live/aws_rds_cdc_verify.py`로 RDS for PostgreSQL 17.12(db.t4g.micro, 파라미터 그룹 `rds.logical_replication=1`)와 로컬 Docker PostgreSQL 17("VM" 역할)에서 확인했다. RDS는 검증용으로 만들어 약 16분 뒤 삭제했다(최종 스냅샷 없음, 잔여 리소스 0).

| 확인 | 결과 |
| --- | --- |
| RDS 조건 | `wal_level=logical`(생성 시 파라미터 그룹으로 바로 적용), 마스터 역할은 `rds_replication` 멤버이고 DB `CREATE` 권한 있음. 구독 전용 역할은 `REPLICATION` 속성 대신 `GRANT rds_replication`으로 만든다 |
| 정방향(RDS → VM, 네이티브 구독) | VM 서버가 RDS에 `verify-full`(RDS 전역 CA 번들을 VM 서버 파일로)과 `passfile`로 접속. 앱이 RDS에 쓰는 동안 20만 행 초기 복사 3.8초 |
| 증분 검증(RDS 추적 슬롯 포함) | 온라인 해시 1.75초, 배리어 쓰기 중지 **0.88초**(21개 청크 중 1개 다시 계산), 양쪽 일치 |
| 역방향(VM → RDS, 워커 relay) | RDS 표시 발행 생성과 주석 갱신 동작. 인터넷 경유로 트랜잭션 63,239건을 39초에 반영(초당 약 1,600건) |
| relay 배리어 | 남은 7,221건 반영 + 증분 검증, 쓰기 중지 **2.6초**, 양쪽 일치 |
| 정리 | RDS·VM 모두 슬롯·발행·구독 0개 |

RDS 마스터는 `rds_superuser`일 뿐 슈퍼유저가 아니다. 그래서 다른 역할의 객체를 지우려면(`DROP OWNED BY`) 먼저 그 역할을 자기에게 부여해야 한다(스크립트에 반영).

## 아직 연결하지 않은 것

- **RDS에서 확인하지 않은 것**:
  - 호스팅 조립 경로(`environment_runtime_composer` → 실제 Secret·라우터·제어 엔드포인트) 전체를 RDS로 실행하지 않았다.
  - RDS에서 앱 쓰기 ACL 펜스(`PostgresEnvironmentWriteFence`)를 실행하지 않았다(로컬 TLS 쌍에서는 검증).
  - VM이 실제 사설망 서버일 때의 RDS 방향 네트워크 경로와, 정기 관측기의 호스팅 위치·Prometheus 스크레이프 경로.
- **추종 종료는 수동**: 권고와 알림까지만 자동이다. `retire_follow()`는 복귀가 더 이상 필요 없다는 판단 뒤 운영자가 실행한다.
- WebSocket·메모리 세션 이전, 무중단 전환, 임의 앱의 writer 조사는 범위 밖이다.
