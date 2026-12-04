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

## 복구 가능성 검사 (추종이 없을 때)

추종이 없으면 복귀는 스냅샷 역방향 복구에 의존한다. 그런데 스냅샷 경로는 좁은 스키마 프로필, 100,000행·64 MiB 한도, `_digest` 형식의 청크 아닌 해시만 다룰 수 있다. 그래서 `check_recoverable()`(읽기 전용)이 다음 두 시점에 이 조건을 확인하고, 맞지 않으면 "register a follow route"로 거부한다.
- `copy()` 시작 전
- `EnvironmentDatabaseCutover.promote()`의 쓰기 중지 예산이 시작되기 전. 이때는 펜스나 트래픽 차단이 아직 없다.

추종이 없는 transport는 청크 검증 자체를 허용하지 않는다. 검사 이후 쓰기가 계속돼 테이블이 한도를 넘으면, 배리어가 반영을 멈추기 전에 거부한다. 그래서 검사에는 10% 여유를 둔다. CDC transport에 이 검사 메서드가 없으면 전환을 거부한다. 확장 스키마나 큰 데이터는 추종을 등록해야 한다. 현재 AWS/VM 조립은 추종을 등록하지 않으므로 이 조건이 그대로 적용된다.

TUG 게임 작업 워커(`environment_jobs`)는 쓰기 중지 전용이라, CDC 등록은 외부 효과 전에 거부한다. CDC는 등록된 환경 효과 경로로 실행한다.

## 실패와 정리

- 시작 단계 실패는 자동 정리한다(잘못된 비밀번호로 시작 실패 후 슬롯·발행 0개를 확인).
- 배리어가 실패하면 그 방향의 복제를 정리하고 "스냅샷 복사로 조정하라"는 안내를 오류에 붙인다. 워커 효과에서 복사 이후 실패하면 실행권(guard)을 다시 확인한 뒤 정리한다. 실행권을 잃었다면 정리하지 않는다. 같은 이름으로 새 워커가 스트리밍 중일 수 있기 때문이다. 이 경우 운영자가 조정한다. 정리는 멱등이다.
- 이전 전체 행 수가 등록 한도를 넘으면 사전 검사에서 거부한다(배리어에서도 다시 확인). 행 수는 적지만 바이트가 큰 테이블은 청크 검증으로 보낸다(추종이 있을 때).
- **남은 복제 슬롯은 원본 WAL을 계속 붙잡아 디스크를 채운다.** 실패 작업을 보류할 때도 슬롯 유무를 먼저 확인한다.
- `health()`(읽기 전용)는 Sky 소유 슬롯마다 활성 여부, `wal_status`, 보유 WAL(`restart_lsn` 기준), 지연 바이트, `safe_wal_size`를 보고한다. 판정은 다음과 같고, 아무것도 지우거나 다시 만들지 않는다.
  - `warning`: 구독자 미연결이거나 보유량이 기준(기본 1 GiB)을 넘음
  - `critical`: `wal_status`가 `unreserved`/`lost`
- 사전 검사는 원본 `max_slot_wal_keep_size`가 무제한(-1)이면 경고를 반환한다. 운영에서는 한도를 두거나 `health()`를 관측에 연결한다(아직 연결하지 않았다).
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

## 아직 연결하지 않은 것

- **AWS/VM 런타임은 코드상 연결만 했다**: 조립 등록의 선택 필드 `continuous_sync`(`RegisteredContinuousSyncRoute`: 발행자 포트, `sky_repl_` 복제 역할, VM DB 서버 안의 RDS CA 경로, 복제 이름)와 Secret 용도 `source_replication_database`가 CDC 등록일 때만 필수이고, 쓰기 중지 등록에서는 금지된다. 이 필드가 없는 기존 등록의 `composition_ref`는 그대로다. 구독자는 등록된 RDS 호스트명에 `verify-full`로 접속한다. VM 서버에서 RDS로의 네트워크 경로, `rds.logical_replication=1`, 실제 RDS 논리복제는 **검증하지 않았다**. 원본 `wal_level`과 `REPLICATION` 권한은 실행 시 사전 검사가 확인한다. RDS → VM 역방향 추종은 등록하지 않는다. RDS가 사설 VM에 접속하는 경로가 보통 없기 때문이다.
- **검증 시간**: 청크·병렬화했지만 배리어 해시는 여전히 데이터 크기에 비례한다(95만 행 약 11초, 고부하 로컬). 차단 전에 대량 데이터를 검증하고 차단 후에는 변경분만 비교하는 증분 방식은 후속 과제다. 검토한 결과, 지금 구조로는 실익이 작다.
  - 미리 검증하려면 양쪽 상태가 같은 LSN 시점이어야 하는데, 구독자를 특정 LSN에서 멈출 수단이 없다.
  - 두 번째 슬롯(`EXPORT_SNAPSHOT`)으로 원본 스냅샷과 변경된 키를 추적해도, 대상 쪽 해시는 차단 중에 다시 계산해야 한다. 그래서 줄어드는 비용은 원본 쪽 절반뿐이다.
  - 의미 있는 단축에는 대상 쪽 변경 추적(예: 구독자 쪽 디코딩이나 테이블별 변경 카운터)이 필요하다.
- **AWS→VM 이전의 역방향 추종(설계 미정)**: 추종은 RDS가 VM을 구독해야 한다. 그러려면 두 가지가 필요하다.
  1. RDS에서 사설 VM으로 가는 네트워크 경로. 현재 등록에는 없다.
  2. RDS 서버에서 쓸 `verify-full`용 CA 지정. 이 설계는 구독자 서버의 CA 파일 경로를 요구하는데, RDS는 서버 파일을 둘 수 없어 같은 방식이 불가능할 수 있다(**확인 필요**).

  대안: Sky 워커가 VM 쪽 변경을 읽어 RDS에 적용하는 외부 반영기를 둔다. 그전까지 AWS→VM CDC 이전의 복귀는 스냅샷 복구 범위로 제한되고, `check_recoverable()`이 이를 강제한다.
- **추종 종료 시점 자동화**: 발행 주석에 시작 시각과 모드(`copy`/`follow`)를 기록한다. `health()`는 추종이 승인된 `source_retention_seconds`를 넘으면 `recommendation: retire_follow`(`automatic: false`)를 낸다. 실제 종료(`retire_follow()`)는 운영자나 후속 작업이 한다. 이 권고를 정기 관측에 연결하지는 않았다.
- WebSocket·메모리 세션 이전, 무중단 전환, 임의 앱의 writer 조사는 범위 밖이다.
