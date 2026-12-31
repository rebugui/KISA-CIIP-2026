# DBMS 연결과 증적

접속이나 쿼리가 오래 걸릴 수 있습니다. 중단하려면 `Ctrl+C`를 누르세요. PostgreSQL은 사용자가 지정한 `PGCONNECT_TIMEOUT`을 따릅니다. 점검이 끝나면 `results/tmp/`에서 이번 실행의 폴더를 지웁니다. MSSQL PowerShell 점검은 다른 실행과 공유하는 `results/tmp/`를 남깁니다. `results/by-database/` 등 보고서 폴더는 유지합니다.

## 승인 문서와 담당자 진술 입력

CUBRID·Tibero·MySQL·PostgreSQL·Oracle·MSSQL의 Bash 점검에서 승인 문서를 요청하면 검토한 파일의 절대경로를 입력하세요. 담당자 설명을 남기려면 첫 줄에 `진술`을 입력한 뒤 설명을 쓰고 한 줄에 `.`을 입력합니다. 설명은 해당 항목의 JSON·TXT 보고서에 기록됩니다. 승인 여부는 원본 문서로 확인하며, 별도 카탈로그 증적으로 확정한 판정도 함께 보존합니다.

DBA 조회 결과는 화면에 SQL 또는 수집 명령이 표시되는 해당 조회 자료 질문에서 제출하세요. 승인 문서 질문에 파일 내용을 잘못 붙여 넣었다면 한 줄에 `.`을 입력한 뒤 같은 질문에 다시 답할 수 있습니다.

## Altibase 폴더 점검

`08.DBMS/Altibase/`를 내부 `lib/`와 함께 로컬 DB 서버에 복사합니다. `CIIP_ALTIBASE_TARGET`에는 대상 인스턴스의 정확한 `V$DATABASE.DB_NAME`을 지정합니다. 기본 TCP 포트는 20300이며 다른 인스턴스는 `CIIP_ALTIBASE_PORT`로 구분합니다.

```bash
export CIIP_ALTIBASE_TARGET=mydb
bash /opt/ciip/Altibase/D09_check.sh
bash /opt/ciip/Altibase/08.DBMS_Altibase_run_all.sh
```

- 자동 조회에는 설치된 Altibase iSQL과 카탈로그 읽기 권한을 사용합니다. `ALTIBASE_HOME/bin`을 PATH에 추가하고 `CIIP_ALTIBASE_ISQL_LOGIN_FILE`에 실행 사용자 소유의 0400 또는 0600 인증 파일 경로를 지정합니다. 파일에는 계정명과 비밀번호를 줄마다 하나씩 쓰고 마지막 줄도 줄바꿈합니다. 자동 연결은 로컬 루프백으로만 수행합니다. 지원하는 비밀번호 문자는 영문자, 숫자 및 `_ @ % + . # ! -`입니다. 다른 인증 방식은 기존 승인 세션에서 조회합니다.
- D-07에서 특정 DB를 점검할 때는 DB명과 로컬 포트를 지정하고 서비스 프로세스 정보를 읽을 수 있는 계정으로 실행합니다. iSQL에서 실제 DB명·포트·호스트명을 확인한 뒤, 해당 Linux TCP 리스너를 소유한 Altibase 프로세스의 유효 UID를 점검합니다. 실행 파일·리스너·DB명 중 하나라도 확인하기 어렵거나 동시 리스너를 구분할 수 없으면 수동진단입니다. 대상명과 포트를 모두 생략한 결과는 호스트에서 보이는 데몬 전체에 대한 판정입니다.
- 수동 입력 시 화면의 대상명 확인 SQL과 항목 SQL을 같은 로컬 인스턴스의 같은 세션에서 실행합니다. 전체 출력을 붙여 넣고 한 줄에 `.`을 입력하세요. 승인 목록과 검토한 증적 파일은 첫 줄에 대상 확인 행 `CIIP:TARGET:<서버 호스트명>:<리스너 포트>:<DB명>:END`를 포함하고 화면에 절대경로를 입력합니다. 기존 `CIIP_ALTIBASE_*_EVIDENCE`와 승인 문서 경로에도 같은 표식이 필요합니다. 기존 DB명 전용 표식은 현재 SQL로 다시 수집하세요. D-03의 `CIIP_ALTIBASE_PASSWORD_POLICY_MAX_DAYS`는 대상 표식 다음 줄에 승인된 최대 일수를 쓴 기관 문서 파일의 경로입니다. 승인 목록에는 실제 기관 기록으로 확인한 값만 씁니다. 문서 질문에 설명만 입력하면 해당 항목의 담당자 진술로 보관하고 MANUAL로 마칩니다.
- 개별 점검은 부족한 자료를 즉시 받습니다. 전수 실행기는 전체 자동 점검 후 보완 자료를 요청하고 D-02와 D-06의 동일 인스턴스 계정 목록을 재사용합니다. Enter는 현재 질문을, EOF는 남은 질문을 건너뜁니다. 자료가 충분하면 최초 보고서에 판정하고 부족하면 수동진단과 후속 확인 방법을 기록합니다.
- D-03은 같은 인스턴스에서 조회한 전체 계정 목록(SYS 포함), 사용 기간, 검증 함수와 실행 중인 `CASE_SENSITIVE_PASSWORD`를 대조합니다. 가이드 조치 예시는 `1`입니다. 대소문자를 구분하지 않거나 기존 제출본에 설정값이 없으면 설정과 기관 정책을 확인합니다. 별도로 확인된 사용 기간 초과나 검증 함수 미설정은 취약으로 기록합니다.
- 대상명을 지정한 보고서는 플랫폼 폴더의 `results/by-database/<DB명>-<포트>/`에 쌓입니다. 같은 대상의 항목 재실행은 직전 점검 ID를 연결합니다. 대상이 다른 점검에서는 해당 인스턴스의 이름과 포트를 먼저 지정하세요.


## Tibero 폴더 점검

`08.DBMS/Tibero/`를 내부 `lib/`와 함께 복사합니다. `CIIP_TIBERO_TARGET`에는 대상 인스턴스의 `V$INSTANCE.INSTANCE_NAME`을 지정합니다. `CIIP_TIBERO_TARGET=prod1 bash D09_check.sh`는 로그인 실패 제한을, `CIIP_TIBERO_TARGET=prod1 bash 08.DBMS_Tibero_run_all.sh`는 16개 항목을 점검합니다.

DBA는 승인된 세션에서 화면의 대상 확인 SQL과 항목별 조회 SQL을 실행합니다. 전체 결과를 붙여 넣고 한 줄에 `.`을 입력하거나 파일의 절대경로를 입력합니다. 같은 대상에 대한 승인 목록은 문서 파일의 절대경로로 제출합니다. 사전 수집한 디렉터리는 `CIIP_TIBERO_EXPORT_DIR`로 지정하며 `LOGIN_LIMIT_EVIDENCE` 등 화면에 표시된 자료명을 파일명으로 사용합니다. 각 파일에 대상 확인 행(예: `CIIP:TARGET:prod1:END`)이 정확히 한 번 있어야 합니다. 다른 인스턴스 표식이나 오류가 있는 조회 자료는 수동으로 확인합니다.

개별 실행은 부족한 자료를 즉시 요청하고, 전수 실행은 자동 점검을 끝낸 뒤 요청합니다. Enter로 현재 질문을 건너뛸 수 있습니다. 담당자 진술은 JSON과 TXT에 기록하며 판정은 제출한 증적을 기준으로 유지합니다. 동일한 인스턴스의 재점검은 `results/by-database/<인스턴스명>/`에 새 보고서를 저장하고 직전 점검 ID를 연결합니다. 대상 이름을 생략하거나 기존 파일에 대상 확인 행이 없으면 그 자료에 의존하는 항목은 수동진단으로 남습니다. 같은 인스턴스의 승인 세션에서 대상 확인 행과 조회 결과를 함께 수집해 제출하세요.

D-03의 `CIIP_TIBERO_PASSWORD_POLICY_MAX_DAYS`에는 기관 승인 문서의 경로를 지정합니다. 예를 들어 `prod1`에서 승인한 최대 사용 기간이 60일이면 첫 줄에 `CIIP:TARGET:prod1:END`, 두 번째 줄에 `60`을 적습니다.

## MySQL·PostgreSQL 폴더 점검

제품 폴더를 내부 `lib/`와 함께 복사합니다. 폴더 안에서 `bash D02_check.sh`로 단일 항목을 실행하거나 전수 실행기로 26개 항목을 점검합니다. 전수 실행기는 자동 조회를 마치고 부족한 승인 자료를 요청합니다. 자료를 생략하려면 Enter를 누릅니다.

승인 자료를 요청받으면 화면에 표시된 대상과 자료 유형을 첫 두 줄에 적은 문서의 절대 경로를 입력합니다. 예를 들어 TCP로 접속한 MySQL의 D-02 승인 계정 목록은 아래 형식입니다.

```text
CIIP:TARGET:db.example:3306:END
CIIP:FIELD:APPROVED_ACCOUNTS:END
app_reader@localhost
```

PostgreSQL D-07은 대상 DB 서버에서 실행합니다. 연결 주소·포트·DB명·클러스터 ID 또는 `PGDATA`를 지정하면, 실행 중인 SQL 세션의 백엔드 부모 PID와 로컬 `postmaster.pid`의 PID·기동 시각·포트를 대조하고 해당 서비스의 유효 UID를 확인합니다. 서버 버전에 맞는 `pg_controldata`와 `psql`을 PATH에 두세요. 운영체제 프로세스나 데이터 디렉터리를 읽을 수 없거나 DBA 제출본만 있으면 수동진단입니다. 대상 정보를 모두 생략하면 호스트에서 보이는 PostgreSQL 데몬을 점검합니다.

PostgreSQL의 대상 표식에는 연결 주소와 조회할 DB 이름들이 포함됩니다. 화면에 표시된 표식을 그대로 사용하세요. 재점검 보고서는 제품 폴더의 `results/by-database/` 아래에 저장됩니다. 같은 대상·항목의 직전 보고서는 점검 ID로 찾을 수 있습니다.

```bash
cd 08.DBMS/mysql

export DB_HOST=localhost DB_PORT=3306 DB_USER=audit_user
read -r -s -p 'MySQL 비밀번호: ' DB_PASSWORD
export DB_PASSWORD
export CIIP_MYSQL_CONFIG=/etc/my.cnf
bash ./08.DBMS_MySQL_run_all.sh
unset DB_PASSWORD
```

`DB_PORT`를 지정하면 `DB_HOST=localhost`에서도 해당 포트에 TCP로 연결합니다. Unix 기본 소켓으로 진단하려면 `DB_HOST=localhost`로 설정하고 `DB_PORT`를 지정하지 않습니다.

MySQL D-07은 실행 중인 인스턴스와 같은 Linux PID 공간에서 점검합니다. TCP는 `DB_HOST`와 `DB_PORT`를, Unix 소켓은 `DB_HOST=localhost`와 `MYSQL_UNIX_PORT`를 지정합니다. 연결한 DB의 `performance_schema.threads`에서 메인 스레드의 OS ID를 조회하고, 서버 UUID와 로컬 데이터 디렉터리의 `auto.cnf`, PID 파일과 실제 유효 UID를 대조합니다. 해당 자료를 읽을 수 없거나 별도 DBA 제출본만 있으면 수동진단입니다. 대상을 지정하지 않으면 호스트에서 프로세스 이름이 `mysqld`, `mariadbd`, `mysqld-debug`, `mysqld.bin` 중 하나와 일치하는 데몬을 모두 확인합니다. `mysqld_safe`는 제외합니다. [MySQL 스레드 테이블](https://dev.mysql.com/doc/refman/8.4/en/performance-schema-threads-table.html)

MySQL 계정 및 권한 점검에는 대상 인스턴스의 전체 카탈로그를 조회할 수 있는 승인된 계정을 사용합니다. 승인 목록은 `D-02`의 `CIIP_MYSQL_APPROVED_ACCOUNTS`, `D-11`의 `CIIP_MYSQL_SYSTEM_TABLE_APPROVED_ADMINS`, `D-21`의 `CIIP_MYSQL_GRANT_OPTION_APPROVED_ADMINS`에 지정합니다. 각 파일에는 `사용자@호스트`를 한 줄에 하나씩 기록합니다. `D-04`의 `CIIP_MYSQL_APPROVED_ADMIN_GRANTS`에는 `사용자@호스트|SYSTEM:ADMIN`을 사용합니다.

`D-03`의 기관 정책 기준은 `CIIP_MYSQL_PASSWORD_MAX_DAYS`, `CIIP_MYSQL_PASSWORD_MIN_LENGTH`, `CIIP_MYSQL_PASSWORD_MIN_NUMBER_COUNT`(숫자), `CIIP_MYSQL_PASSWORD_MIN_MIXED_CASE_COUNT`(영문 대·소문자 각각), `CIIP_MYSQL_PASSWORD_MIN_SPECIAL_CHAR_COUNT`(특수문자)로 지정합니다. 요구하지 않는 문자 종류는 `0`을 입력합니다. 문자 종류 기준이 없거나 형식이 틀리면 양호를 내지 않습니다. 사용 기간이 무제한인 계정은 `CIIP_MYSQL_PASSWORD_MAX_DAYS`를 지정하면 취약, 지정하지 않으면 수동진단입니다. `LOW` 정책은 문자 종류를 검사하지 않으므로 0개로 비교합니다. `D-06`의 `CIIP_MYSQL_ACCOUNT_USAGE_EVIDENCE`에는 실제 로그인 증적에서 확인한 `사용자@호스트<TAB>사용유형`을 기록합니다. 사용 유형은 `INDIVIDUAL`, `SHARED`, `NON_INTERACTIVE`, `UNKNOWN`입니다. 증적이 필요한 항목은 해당 자료를 제공해야 양호 또는 취약을 확정할 수 있습니다.

`D-14`는 `CIIP_MYSQL_CONFIG`를 지정하지 않으면 표준 위치와 실행 중인 서버의 인자에서 옵션 파일을 찾아 포함 파일까지 권한을 확인합니다. Linux에서는 서버 PID의 `/proc/<PID>/cmdline`에서 공백을 포함한 실행 인수를 읽고, 읽을 수 없으면 `ps`를 사용합니다. 실행 인수 `--datadir`, 서버 옵션의 `datadir`와 작업 디렉터리(`/proc/<PID>/cwd`)를 대조합니다. 설정값이 없으면 작업 디렉터리를 사용합니다. 작업 디렉터리를 읽지 못해도 서버가 하나이고 확인된 절대 경로 설정이 서로 일치하면 그 경로를 점검하고 근거를 표시합니다. 이때 실행 인수 없이 옵션 파일에만 경로가 있으면 서버를 시작한 뒤 파일이 바뀌었을 수 있으므로 양호를 내지 않습니다. 경로가 어긋나거나 확인할 수 없으면 수동진단입니다.

데이터 폴더와 `ib_logfile*`, `#innodb_redo` 폴더 및 그 안의 파일은 기타 사용자가 경로를 통과해 수정할 수 있으면 취약입니다. 데이터 폴더가 링크이면 실제 경로를 확인하고 링크 교체가 가능한 위치는 수동진단합니다. 그룹 쓰기는 서버 계정의 기본 그룹에 그 계정만 속한 경우 허용하며, 다른 구성원이 있거나 확인할 수 없으면 수동진단입니다. 옵션 파일의 그룹 쓰기는 기존대로 취약입니다. 읽기 권한만으로는 취약으로 보지 않습니다.

`D-17`은 감사 로그 테이블에 접근할 수 있는 계정을 `CIIP_MYSQL_SYSTEM_TABLE_APPROVED_ADMINS` 목록과 비교합니다. 관리 권한이 있지만 목록에 없는 계정은 수동진단, 일반 계정은 취약입니다.

MySQL 8.0.46·8.4.13에서 `D-08`은 `mysql.user`의 `User`, `plugin`, `account_locked` 열 조회로 검증했습니다. `D-05`와 `D-09`를 함께 점검할 때는 `Password_reuse_history`, `Password_reuse_time`, `User_attributes`도 사용합니다. 이 세 점검은 인증 문자열 열을 읽지 않고 판정합니다. 전체 일괄 진단에서 다른 항목은 추가 조회 권한이나 별도 증적이 필요할 수 있습니다.

**MySQL 카탈로그를 DBA가 대신 조회하는 경우**

D-01~06·08~11·13·17·18·21·25·26은 직접 SQL 조회가 어려우면 DBA의 조회 결과를 받습니다. 점검 시 사용할 주소·포트 또는 소켓을 지정해 항목 SQL을 생성한 뒤, DBA에게 동일 인스턴스에서 실행하도록 요청하세요. D-02·06은 전체 로그인 목록 하나를 공유합니다.

```bash
DB_HOST=db.example DB_PORT=3306 bash D02_check.sh --print-evidence-sql > accounts.sql
mysql --host=db.example --port=3306 --protocol=TCP --user=reviewer --password \
  --batch --skip-column-names < accounts.sql > accounts.txt
```

점검 중 계정 목록을 요청하면 결과 파일의 절대 경로를 입력하거나 전체 출력을 붙여넣고 다음 줄에 마침표 하나를 입력하세요. D-02에는 기관 승인 계정 목록, D-06에는 계정별 사용 구분이 별도로 필요합니다. 조회가 어려울 때는 대상 인스턴스의 자산대장이나 데이터 디렉터리의 `auto.cnf`에서 독립적으로 확인한 `server_uuid`를 입력합니다. 대상이나 UUID가 다르거나 조회가 끝나지 않았으면 수동진단으로 기록합니다. 사전에 확보한 파일은 `CIIP_MYSQL_CATALOG_ACCOUNTS`(D-02·06) 또는 `CIIP_MYSQL_CATALOG_D13`처럼 항목별 환경 변수로 지정할 수 있습니다. D-03은 기관 정책을 바꿔도 같은 시점의 서버 사용기간·복잡도 증적을 다시 대조할 수 있습니다. 계정·설정 변경 뒤에는 새 SQL 결과를 수집하세요.

PostgreSQL Bash 스크립트의 SQL 연결에는 `DB_ADMIN_USER`, `DB_ADMIN_PASS`, `DB_HOST`, `DB_PORT`를 사용합니다. 일괄 실행 전에 같은 연결 설정으로 `psql`에서 `SELECT current_user;`를 실행해 대상 계정을 확인합니다. 계정에 `pg_authid` 조회 권한이 없으면 `D-08`은 수동진단으로 보고됩니다.

**PostgreSQL DBA 조회 결과 제출**

카탈로그를 조회하는 17개 항목은 `--print-evidence-sql`로 DBA용 읽기 전용 SQL을 출력합니다. 예를 들어 `bash D04_check.sh --print-evidence-sql > d04.sql`을 실행한 뒤 DBA가 같은 서버의 `postgres` DB에서 `psql -XqAt -f d04.sql > d04.rows`로 수집합니다. D-11·18·21은 접속 가능한 모든 DB에서 수집하고, D-26은 원래 점검과 동일한 로그인 역할을 사용하세요. D-14의 파일 권한은 대상 OS에서 확인합니다.

PostgreSQL `D-11`은 각 DB에서 `information_schema`의 실제 테이블과 열에 설치 후 추가된 쓰기 권한도 확인합니다. `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `TRIGGER`, `REFERENCES`가 대상이며 기본 조회 권한은 제외합니다. `PUBLIC`에 부여했거나 비관리자 로그인 역할이 직접 부여, 상속 또는 `SET ROLE`로 사용할 수 있으면 취약입니다. 역할 전환 가능 여부는 PostgreSQL 16 이상에서 `SET`, 이전 버전에서 `MEMBER`로 확인합니다. 추가 권한을 집계할 때는 `pg_catalog`와 합쳐 DB별로 같은 로그인 역할을 한 번만 셉니다. 비관리자 로그인 역할이 사용할 수 없는 부여는 판정에서 제외하고, 직접 접속 시 권한을 받은 역할 이름만 현황에 참고로 표시합니다. 이전 제출 자료에서 위반이 확인되면 취약으로 유지합니다. 위반이 없으면 새 검사 범위가 빠져 수동진단이므로 새 SQL로 자료를 다시 수집하세요.

PostgreSQL `D-14`는 데이터 디렉터리의 `postmaster.pid`와 서버 시작 시각을 비교해 같은 서버에서 실행 중인지 확인합니다. 같은 서버이면 설정 파일, 데이터 디렉터리, 로그와 서버 계정의 `.psql_history` 권한을 확인합니다. `include`, `include_if_exists`, `include_dir`로 지정한 파일은 비어 있어도 확인합니다. 이 파일이 있는 폴더와 `include_dir` 폴더에 그룹이나 기타 사용자의 쓰기 권한이 있으면 서버가 읽을 설정 파일을 넣거나 바꿀 수 있으므로 취약입니다. 이 폴더들의 상위 폴더는 기타 사용자의 쓰기 권한만 판정합니다. `pg_hba.conf`와 `pg_ident.conf`에서 `@파일`로 지정한 파일과 그 폴더도 같은 기준으로 확인합니다. 설정 파일, 데이터 디렉터리, 상위 디렉터리, 로그와 `.psql_history`의 소유자가 root나 서버 계정이 아니면 소유자를 표시하고 수동진단으로 기록합니다. 데이터 디렉터리를 읽을 수 있는 root나 서버 계정으로 실행하세요. `CIIP_POSTGRES_LOCAL_FILESYSTEM`에 1을 지정하면 비교를 생략하고, 0을 지정하면 파일을 확인하지 않습니다.

PostgreSQL `D-10`은 외부 수신이면 적용 중인 `pg_hba` 규칙을 읽습니다. 원격 접속을 허용하는 규칙이 모두 IP 주소 하나씩만 지정하면 양호입니다. 대역, 호스트 이름, `all`이 있거나 형식 오류가 있는 규칙이 있으면 수동진단입니다. 파일을 바꾸고 설정을 다시 적용하지 않았거나 DBA 제출 자료를 사용한 경우도 수동진단입니다.

최초 점검의 자료 요청에 파일 경로를 입력하거나 전체 출력을 붙여 넣고 마침표 하나로 마칩니다. 자산대장 또는 대상 서버의 `pg_controldata`에서 독립 확인한 `system_identifier`를 입력하세요. DNS 이름을 쓸 때는 `CIIP_POSTGRESQL_SERVER_ADDRESS`에 대조할 서버 IP를 지정합니다. 조회 범위·건수·커밋 완료 표지가 부족하면 수동진단으로 남습니다.

PostgreSQL의 `D-02`에는 `CIIP_POSTGRES_APPROVED_ROLES`, `D-04`에는 `CIIP_POSTGRES_APPROVED_SUPERUSERS`로 대상 서버의 승인 역할 목록 파일을 지정합니다. 역할 이름은 카탈로그 표기와 동일하게 한 줄에 하나씩 기록합니다. `D-04` 목록에는 슈퍼유저뿐 아니라 `CREATEROLE`, `CREATEDB`, `REPLICATION`, `BYPASSRLS` 속성이 있는 역할과 슈퍼유저 역할의 구성원도 적습니다. 이 역할이 목록에 없으면 수동진단입니다. 목록을 제공하지 않으면 해당 항목은 수동 확인으로 보고됩니다. `D-02`에서 로그인할 수 없는 역할(`NOLOGIN`)은 목록에 없어도 취약으로 세지 않고 상태를 표시합니다. DBA 제출 자료만으로 판정할 때는 이 상태를 알 수 없어 목록과 그대로 대조합니다.

`D-20`은 `CIIP_POSTGRES_DATABASE`에 지정한 데이터베이스의 사용자 관계 객체 및 루틴 소유자를 확인합니다. 기본값은 `postgres`입니다. 데이터베이스마다 실행하고 해당 데이터베이스에 적용되는 승인 소유자 목록을 `CIIP_POSTGRES_APPROVED_OBJECT_OWNERS`로 지정합니다. 이 목록에는 DB 관리자와 응용 프로그램 관리자 역할만 적습니다. 일반 사용자 역할을 적으면 잘못된 양호가 나옵니다. 슈퍼유저가 아닌 소유자가 없으면 목록 없이도 양호입니다.

SQL Server Linux의 Bash `D-14`는 단독 실행에서 주요 파일 또는 디렉터리의 절대 경로를 인수로 받습니다. 일괄 실행에서는 `CIIP_MSSQL_CONFIG`에 확인할 절대 경로 하나를 지정합니다. 경로를 지정하지 않으면 이 서버에서 `sqlservr`가 실행 중일 때만 `/var/opt/mssql`의 설정 파일과 데이터·로그·비밀 폴더를 확인합니다. 확인한 경로와 상위 디렉터리의 권한을 확인하고, 심볼릭 링크를 거치면 실제 대상의 상위 경로도 확인합니다. 전체 주요 파일 목록, 소유권 또는 ACL 검토가 필요하면 수동진단으로 남습니다.

SQL Server Bash·PowerShell의 `D-20`과 `D-21`은 일괄 실행 전에 `CIIP_MSSQL_DATABASE`로 대상 데이터베이스를 지정합니다. 개별 실행에서는 첫 번째 인수가 우선하며, 둘 다 생략하면 `master`를 확인합니다. 승인 정책이 다른 데이터베이스는 각각 실행합니다.

SQL Server `D-21`은 역할이 아닌 주체에 직접 부여한 `WITH GRANT OPTION`이 한 건이라도 있으면 취약입니다. `D-24`는 `master`의 레지스트리 관련 확장 저장 프로시저 실행 권한이 `guest`나 `public`에 있으면 취약이고, 스키마·데이터베이스 단위 권한까지 0건이면 양호입니다. SQL Server는 기본으로 `xp_regread` 같은 일부 프로시저를 `public`에 허용하므로 가이드대로 회수하지 않은 설치는 취약으로 나옵니다. DBA 제출 자료만으로는 양호로 판정하지 않습니다.

Windows PowerShell `D-14`는 주요 파일이나 그 폴더에 `Everyone`, `Users`, `Authenticated Users` 같은 일반 그룹의 수정 권한이 있으면 취약으로 판정합니다. 거부 규칙이 함께 있거나 일반 그룹의 수정 권한이 없으면 나머지 계정을 확인하도록 수동진단으로 기록합니다.

Altibase와 Tibero의 `D-25`는 각각 `ALTIBASE_HOME`과 `TB_HOME` 아래의 설치 빌드를 조회합니다. Tibero는 대상 인스턴스의 `TB_SID`도 지정합니다. 실행 중인 DB의 빌드와 일치하는지 확인하고 벤더 보안 권고와 대조합니다.

Altibase에서는 승인된 읽기 전용 세션에서 D-25 입력 화면의 대상 확인 SQL과 `bash D25_check.sh --print-sql`로 출력한 빌드 조회 SQL을 차례로 실행합니다. 대상 확인 행과 빌드가 모두 포함된 출력 파일을 `CIIP_ALTIBASE_RUNNING_BUILD_EVIDENCE`로 지정할 수 있습니다. D-25가 설치 빌드와 실행 빌드를 각각 기록하고 일치 여부를 표시합니다. 증적을 수집한 세션과 설치 경로가 같은 인스턴스를 가리키는지 확인한 뒤, 공급사 보안 권고와 패치 이력을 대조합니다.

Tibero에서는 `bash D25_check.sh --print-sql`로 출력한 SQL이 `V$VERSION`에서 실행 빌드 번호를 조회합니다. 같은 대상의 조회 출력 파일을 `CIIP_TIBERO_RUNNING_BUILD_EVIDENCE`로 지정하면 `tbboot -v`의 설치 빌드 번호와 대조합니다. 설치 버전 출력에 빌드 번호가 없으면 실행 번호만 기록하고 설치 측 번호를 추가로 확인하도록 안내합니다.

공개 Docker 이미지에서 SQL 점검을 검증하려면 벤더가 발급한 유효 라이선스가 필요합니다. 설치 빌드 조회는 엔진 기동 없이 수행할 수 있습니다. Altibase 7.3.0.2.0과 8.1.0.0.1, Tibero 7.2.6 Build 322442에서 설치 빌드와 증적 없는 통합 실행을 확인했습니다. [Altibase 이미지 안내](https://hub.docker.com/r/altibase/altibase) [Altibase 지원 포털](https://support.altibase.com/en/) [Tibero 이미지 안내](https://hub.docker.com/r/tiberoofficial/tibero) [Tibero 체험 라이선스 안내](https://www.tibero.com/en/downloads/Tibero)

Altibase 8.1 이미지의 시작 모드는 `MODE=foreground`입니다. 라이선스 검사에는 MAC 주소가 있는 인터페이스가 필요하므로, 외부 접속을 차단한 Docker 내부 네트워크에서 기동합니다.

Altibase와 Tibero의 `D-02`는 승인된 읽기 전용 세션에서 해당 제품의 `bash D02_check.sh --print-sql`로 출력한 SQL을 실행해 전체 카탈로그 결과를 수집합니다. 행이 잘리거나 줄바꿈되지 않도록 클라이언트 출력 폭을 설정합니다. 결과 파일은 `CIIP_ALTIBASE_ACCOUNT_EVIDENCE` 또는 `CIIP_TIBERO_ACCOUNT_EVIDENCE`로, 같은 DB의 승인 목록은 `CIIP_ALTIBASE_APPROVED_ACCOUNTS` 또는 `CIIP_TIBERO_APPROVED_ACCOUNTS`로 지정합니다. 승인 목록에는 카탈로그와 동일한 계정명을 한 줄에 하나씩 기록합니다. Oracle, Tibero, MySQL의 `D-02`는 잠긴 계정이 목록에 없어도 취약으로 세지 않습니다. 이전에 모은 결과에는 잠김 상태가 없으므로 현재 SQL로 다시 모으세요.

Oracle과 Tibero의 `D-03`은 비밀번호 만료 유예 기간도 확인합니다. 이전에 모은 결과에는 이 값이 없어 다른 위반이 없으면 수동진단으로 보고하므로, 현재 SQL로 다시 모으세요.

Altibase의 `bash D02_check.sh --print-sql`로 출력한 SQL은 사용자 정의 역할을 D-02·D-06의 계정 검토에서 제외합니다. 기존 수집본에 역할이 섞여 있으면 현재 SQL로 다시 수집하고 승인 목록과 사용 구분 증적을 다시 대조하세요. 내장 `PUBLIC`은 수집 결과에 남으므로 사용 구분 증적에서는 `NON_INTERACTIVE`로 기록합니다. Altibase D-02·D-06 계정 증적에는 내장 계정 `SYS`와 `SYSTEM_`가 모두 있어야 합니다.

Altibase `D-01`은 `SYS`와 `SYSTEM_`의 상태와 초기 비밀번호 변경 이력을 확인해야 양호를 반환합니다. `bash D01_check.sh --print-sql`로 출력한 SQL로 현재 상태를 조회한 뒤 검토한 증적을 `CIIP_ALTIBASE_DEFAULT_ACCOUNT_EVIDENCE`로 지정합니다. `SYS`만 기록한 기존 증적에서 초기 비밀번호 유지가 확인되면 취약, 그 외에는 수동진단입니다.

Altibase와 Tibero의 `D-04`는 해당 제품의 `bash D04_check.sh --print-sql`로 출력한 SQL이 수집한 시스템 권한과 역할 부여를 승인 목록과 대조합니다. 제품별 `CIIP_ALTIBASE_GRANT_EVIDENCE` 또는 `CIIP_TIBERO_GRANT_EVIDENCE`와 대응하는 `*_APPROVED_GRANTS`를 지정합니다. 승인 목록에는 조회된 `계정|SYSTEM:권한`, `계정|ROLE:역할`, Tibero의 `SYS|BUILTIN`을 한 줄에 하나씩 기록합니다. Tibero는 관리 권한을 위임할 수 있는 기록의 `:ADMIN` 접미사도 비교합니다.

두 제품 모두 관리자 범위로 제한한 `CIIP:D04ADMIN:` 증적을 사용합니다. 기존 증적이 있으면 각 제품의 현재 D-04 조회문으로 다시 수집하세요. 관리자 시스템 권한이 있는 역할은 역할 자체의 권한과 계정에 부여된 역할 기록을 각각 검토합니다. Altibase의 기본 계정 `SYS`와 `SYSTEM_`은 승인 목록에 적지 않아도 됩니다. 스크립트가 DB를 직접 조회했고 관리자 권한이 두 계정에만 있으면 승인 목록 없이 양호입니다. DBA가 제출한 자료만 있으면 같은 내용이어도 승인 목록이 없을 때 수동진단입니다. 지정한 승인 목록 파일을 읽을 수 없거나 대상 DB 표식이 맞지 않을 때도 수동진단입니다. 조회문은 새 사용자에게 자동으로 부여되는 권한을 관리자 권한으로 세지 않습니다. 가이드 표의 9개와 Altibase SQL Reference에 자동 부여로 적힌 `CREATE DATABASE LINK`, `ALTER SESSION`이 여기에 해당합니다. 이 두 권한은 Administrator's Manual의 자동 부여 목록에는 없습니다. Tibero에서는 다른 역할을 통해 상속된 관리자 권한에 이르는 각 역할 부여도 검토합니다.

Altibase `D-20`은 `bash D20_check.sh --print-sql`로 조회문을 출력합니다. 승인된 읽기 전용 세션에서 조회문을 실행하고 결과를 `CIIP_ALTIBASE_OBJECT_OWNER_EVIDENCE`로 받습니다. 같은 인스턴스의 승인된 객체 소유자 목록은 `CIIP_ALTIBASE_APPROVED_OBJECT_OWNERS`로 지정합니다. 별도 권한을 부여하지 않은 객체도 카탈로그의 실제 소유자를 검사합니다. 스크립트가 DB를 직접 조회했고 객체 소유자가 `SYS`와 `SYSTEM_`뿐이면 승인 목록 없이 양호입니다. DBA가 제출한 자료만 있거나 지정한 승인 목록을 읽을 수 없으면 수동진단입니다. [Altibase 객체 메타 테이블](https://manual.altibase.com/7.3/ref/general/3.-The-Data-Dictionary/Meta-Tables/)

Altibase `D-21`은 `bash D21_check.sh --print-sql`로 조회문을 출력합니다. 승인된 읽기 전용 세션에서 조회문을 실행하고 결과를 `CIIP_ALTIBASE_GRANT_OPTION_EVIDENCE`로 받습니다. 재부여 주체가 있으면 `CIIP_ALTIBASE_GRANT_OPTION_APPROVED_ADMINS`에 같은 인스턴스에서 실제 관리자 권한과 기관 승인을 확인한 계정만 한 줄에 하나씩 지정하세요. Altibase에서 역할에 객체 권한을 부여할 때는 `WITH GRANT OPTION`을 사용할 수 없습니다. 일반 사용자의 불필요한 재부여 권한은 회수하고 업무에 필요한 객체 권한만 역할에 부여하세요. [Altibase GRANT 문서](https://manual.altibase.com/7.3/ref/sql/3.-Data-Definition-Language/GRANT/)

Altibase와 Tibero의 `D-09`는 해당 제품의 `bash D09_check.sh --print-sql`로 출력한 SQL 결과를 사용합니다. 결과 파일을 `CIIP_ALTIBASE_LOGIN_LIMIT_EVIDENCE` 또는 `CIIP_TIBERO_LOGIN_LIMIT_EVIDENCE`로 지정합니다. Tibero는 데이터베이스 비밀번호 계정의 프로파일 상속을 확인합니다. 외부 인증 계정의 제한은 해당 인증 시스템에서 확인합니다.

Altibase와 Tibero의 `D-05`는 해당 제품의 `bash D05_check.sh --print-sql`로 출력한 SQL 결과를 사용합니다. 결과 파일은 `CIIP_ALTIBASE_PASSWORD_REUSE_EVIDENCE` 또는 `CIIP_TIBERO_PASSWORD_REUSE_EVIDENCE`로 지정합니다. Altibase는 계정 카탈로그의 재사용 횟수와 `SYS_PASSWORD_LIMITS_`의 재사용 대기 기간을 확인합니다. 조회 결과로 제한을 확인할 수 없는 계정은 수동진단으로 보고합니다.

- Altibase `D-05`·`D-09`는 비밀번호 정책이 꺼진 로그인 가능 계정을 기준 미충족으로 집계합니다. 정책이 꺼진 잠긴 계정은 정책 적용 여부를 수동으로 확인합니다.
- Tibero `D-05`·`D-09`는 누락되거나 중복된 프로파일 값을 확인 필요로 집계합니다. `D-05`에서 재사용 기간과 횟수가 모두 `UNLIMITED`인 경우에는 대상 버전에서 실제 정책 동작을 확인합니다.
- 위 집계 조건은 합성 카탈로그로 회귀 검증했습니다. 제품의 SQL 클라이언트에서 조회를 성공적으로 마친 증적만 실제 진단에 사용합니다. 실행 중인 Altibase·Tibero에서의 SQL 검증에는 유효한 라이선스가 필요합니다.

Altibase와 Tibero의 `D-10`은 Bash와 기본 시스템 도구로 실행 중인 리스너의 설정 사본을 검사합니다. Altibase는 `altibase.properties`, Tibero는 `$TB_SID.tip` 경로를 첫 번째 인수로 전달합니다. 외부 허용 목록이 적용 중이면 그 사본을 두 번째 인수로 전달합니다. 대상 인스턴스에 적용된 사본인지 확인한 뒤 `CIIP_D10_ACTIVE_CONFIG=1`과 `CIIP_D10_ADDRESS_FAMILY=ipv4|ipv6|both` 중 실제 주소 체계를 지정합니다. 리스너 밖의 방화벽 정책은 별도로 확인합니다. 인수를 생략하면 `ALTIBASE_HOME/conf/altibase.properties` 또는 `TB_HOME/config/$TB_SID.tip`의 접속 규칙을 참고로 표시하고 수동진단으로 기록합니다. Altibase 설정에 `NET_CONN_IP_STACK`이 명시되어 있으면 입력한 주소 체계와 대조합니다. 값이 일치하지 않거나 설정이 중복되면 수동진단으로 기록합니다. Altibase는 규칙의 적용 순서에 따라 판정이 달라지면 수동진단으로 보고합니다. 적용 순서를 실제 연결이나 해당 버전의 공급사 안내에서 확인했으면 `CIIP_ALTIBASE_ACCESS_RULE_ORDER=first-match` 또는 `permit-priority`를 지정합니다. Altibase의 양호 판정에는 기관이 허용하는 최소 프리픽스 길이 `CIIP_ALTIBASE_D10_MIN_PREFIX_IPV4`(1~32), `CIIP_ALTIBASE_D10_MIN_PREFIX_IPV6`(1~128) 중 주소 체계에 해당하는 값이 필요합니다. 유효한 허용 규칙 하나라도 이보다 넓으면 취약, 값이 없거나 형식이 틀리면 수동진단입니다. 규칙별로 비교하며 여러 규칙을 합친 범위는 계산하지 않습니다. Tibero의 외부 허용 목록에는 세미콜론으로 구분한 주소도 사용할 수 있습니다. [Tibero 외부 허용 목록 안내](https://support.tibero.com/hc/ko/articles/13805819738639-LSNR-INVITED-IP-LSNR-INVITED-IP-FILE-%EC%84%A4%EC%A0%95-%EC%8B%9C-%EC%A3%BC%EC%9D%98-%EC%82%AC%ED%95%AD)

### DBMS 진단

```bash
# MySQL
cd 08.DBMS/mysql
bash ./08.DBMS_MySQL_run_all.sh

# PostgreSQL
cd 08.DBMS/postgresql
# D-17 기관 감사 DB와 쉼표로 구분한 스키마.테이블 목록 지정
CIIP_POSTGRESQL_AUDIT_DB=appdb \
  CIIP_POSTGRESQL_AUDIT_TABLES=audit.events,audit.archive \
  ./08.DBMS_PostgreSQL_run_all.sh
# 개별 실행에서도 감사 대상을 지정할 수 있습니다.
# CIIP_POSTGRESQL_AUDIT_DB=appdb bash D17_check.sh audit.events
# D-03은 기관 정책에 따라 CIIP_POSTGRESQL_PASSWORD_MAX_DAYS를 지정합니다.
# PostgreSQL 기본 SQL 문 기록이 필수인 경우 D-26에 CIIP_POSTGRESQL_REQUIRED_LOG_STATEMENT를 지정합니다.
# pgAudit로 감사하는 환경에서는 실제 감사 범위와 기록을 기관 정책과 대조합니다.
# D-26의 접속 대상 DB는 CIIP_POSTGRESQL_AUDIT_DATABASE로 지정합니다. 기본값은 postgres입니다.
# D-26은 선택한 DB와 접속 역할에 적용된 log_statement 값과 출처를 보고합니다.
# DB·역할별 설정이 있으면 각 조합을 확인하고 실제 로그와 보관 정책을 대조합니다.

# Oracle
cd 08.DBMS/Oracle
# D-02 승인 계정 증적이 있을 때 대상 서비스의 계정명을 한 줄에 하나씩 기록한 파일 지정
# export CIIP_ORACLE_APPROVED_ACCOUNTS=/absolute/path/to/approved-accounts.txt
# D-03 기관의 최대 비밀번호 사용 일수와 검증한 복잡도 함수 목록 지정
# export CIIP_ORACLE_PASSWORD_POLICY_MAX_DAYS=90
# export CIIP_ORACLE_PASSWORD_POLICY_APPROVED_FUNCTIONS=/absolute/path/to/approved-functions.txt
# D-04 승인된 관리자 권한을 계정 또는 역할별로 한 줄에 하나씩 지정
# 형식 예시 SYS|SYSTEM:SYSDBA, DBA_TEAM|ROLE:DBA (각각 별도 줄)
# export CIIP_ORACLE_APPROVED_ADMIN_GRANTS=/absolute/path/to/approved-admin-grants.txt
# D-17 승인된 감사 기록 소유자·접근 계정·역할을 한 줄에 하나씩 지정
# export CIIP_ORACLE_APPROVED_AUDIT_ACCOUNTS=/absolute/path/to/approved-audit-accounts.txt
# D-20, D-21은 각각 승인한 객체 소유자와 권한 재부여 주체를 한 줄에 하나씩 지정
# export CIIP_ORACLE_APPROVED_OBJECT_OWNERS=/absolute/path/to/approved-owners.txt
# export CIIP_ORACLE_APPROVED_GRANT_OPTION=/absolute/path/to/approved-grantees.txt
# D-25 벤더 보안 권고와 대조한 승인 빌드 번호 지정
# export CIIP_ORACLE_APPROVED_BUILD=<major.update.revision.increment.extension>
# D-26 전체 사용자에 적용할 필수 통합 감사 규칙을 한 줄에 하나씩 지정
# 목록은 UTF-8을 사용합니다. 파일 시작의 BOM 한 개와 CRLF 줄바꿈을 허용합니다.
# 형식 예시 CIIP_ACCESS|LOGON|YES|YES (정책명|작업|성공 감사|실패 감사)
# YES는 해당 결과의 감사가 필수임을, NO는 해당 결과의 감사 여부를 요구하지 않음을 뜻합니다.
# export CIIP_ORACLE_REQUIRED_AUDIT_RULES=/absolute/path/to/required-audit-rules.txt
bash ./08.DBMS_Oracle_run_all.sh

# MSSQL
cd 08.DBMS/MSSQL
# D-02 승인된 서버 로그인 이름을 한 줄에 하나씩 지정
# export CIIP_MSSQL_APPROVED_LOGINS=/absolute/path/to/approved-logins.txt
# D-04 승인된 관리자 부여를 주체명|ROLE:sysadmin 또는 주체명|SYSTEM:CONTROL SERVER 형식으로 한 줄에 하나씩 지정
# export CIIP_MSSQL_APPROVED_ADMIN_GRANTS=/absolute/path/to/approved-admin-grants.txt
# D-06 로그인명<TAB>사용유형 증적 파일 지정 (INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN)
# export CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE=/absolute/path/to/login-usage.tsv
bash ./08.DBMS_MSSQL_run_all.sh
```

Oracle은 `08.DBMS/Oracle/` 폴더를 내부 `lib/`와 함께 복사합니다. `bash D02_check.sh`로 한 항목을, `bash 08.DBMS_Oracle_run_all.sh`로 26개 항목을 점검합니다. 카탈로그 조회에는 SQL*Plus와 대상 서비스의 조회 권한이 필요합니다. 조회할 뷰와 판정에 필요한 열은 각 항목의 `--print-sql`로 확인할 수 있습니다. 예를 들어 `bash D25_check.sh --print-sql`은 실행 버전과 SQL 패치 이력을 확인하는 두 질의를 출력합니다.

SQL*Plus로 자동 조회할 수 없으면 `bash D01_check.sh --print-evidence-sql > d01.sql`로 해당 항목의 증적 SQL을 만듭니다. 점검에 지정한 호스트·포트·서비스명으로 연결한 DBA 세션에서 `SPOOL d01.txt`, `@d01.sql`, `SPOOL OFF`를 실행하세요. 자료 요청에 파일의 절대 경로를 입력하거나 첫 표식부터 완료 표식까지 붙여 넣고 한 줄에 `.`을 입력합니다. 접속 주소·서비스·항목·완료 표식과 SYS 소유 뷰를 사용한 조회 형식을 확인합니다. 구형 제출본에서 조회 출처를 확인할 수 없으면 최신 항목 스크립트로 증적을 다시 수집하세요. 승인 문서를 생략하거나 설명만 제공하면 추가 확인이 필요한 항목은 수동진단으로 남습니다.

SQL Server와 Oracle에 직접 접속해 점검하면 건수만으로 판정하는 항목도 해당 계정, 권한, 주소를 한 번 더 조회해 현황에 적습니다. 이 조회는 판정에 영향을 주지 않으며, 실패하면 `상세 이름: 조회하지 못함`으로 적습니다. DBA 제출 자료를 사용하면 추가로 조회하지 않습니다.

Oracle `D-17`과 `D-20`은 조회한 계정이 `SYS`, `SYSTEM` 같은 Oracle 기본 관리자 계정뿐이면 승인 목록 없이도 양호로 판정합니다. 다른 계정이 있으면 승인 목록과 대조합니다.

Oracle `D-07`은 `ORACLE_SID`를 지정하지 않으면 서버에서 보이는 모든 Oracle 인스턴스의 실행 계정을 확인합니다. 모두 root이면 취약, 모두 일반 계정이면 양호이고, 섞여 있거나 인스턴스 이름 또는 계정을 확인할 수 없으면 수동진단입니다. `DBMS_SID`는 서비스 이름일 수 있으므로 인스턴스를 고르는 데 쓰지 않습니다.

Oracle `D-10`은 리스너와 같은 폴더의 `sqlnet.ora`에서 `TCP.VALIDNODE_CHECKING`과 `TCP.INVITED_NODES`를 읽습니다. 검사가 켜져 있고 허용 목록이 모두 IP 주소 하나씩이며 리스너가 시작된 뒤 파일이 바뀌지 않았으면 양호로 판정합니다. 대역, 호스트 이름, 포함 파일이 있거나 적용 여부를 확인할 수 없으면 수동진단입니다. 파일의 수정 시각과 상태 변경 시각을 모두 비교합니다. `lsnrctl status`의 `Uptime`으로 시간대를 확인할 수 없으면 리스너 시작 전후 하루 안에 바뀐 파일은 수동진단입니다. `D-15`의 양호 판정도 같은 방식으로 비교합니다.

Oracle `D-12`는 실행 중인 리스너의 버전과 인증 방식을 함께 확인합니다. [KISA 상세가이드](https://www.kisa.or.kr/2060204/form?lang_type=KO&postSeq=22) 636쪽은 12c Release 2 이후를 적용 제외로 설명합니다. [Oracle의 12c Release 1 변경 내역](https://docs.oracle.com/en/database/oracle/oracle-database/18/upgrd/behavior-changes-oracle-database-12c-121.html)은 12.1부터 리스너 비밀번호 기능 지원이 종료됐다고 명시합니다. 이 프로젝트는 12.1도 로컬 OS 인증이 확인되면 `N/A`로 기록합니다. 12.1 점검 시 두 문서의 기준 차이와 기관의 적용 결정을 별도 검토 기록에 남기세요.

Oracle `D-14`는 Oracle 서버에서 실행하고 주요 파일 목록을 모두 조회할 수 있는 서비스에 연결합니다. `TNS_ADMIN`을 지정할 때는 대상 설치의 네트워크 설정 디렉터리를 사용합니다. `D-15`는 `CIIP_ORACLE_LISTENER`로 지정한 리스너를 검사하며 기본값은 `LISTENER`입니다. 설정 파일의 수정 시각이 리스너 시작 시각과 같거나 더 최근이면 `수동진단`을 보고합니다. 재로드한 환경에서는 관리자가 적용 상태를 별도로 확인합니다. Oracle Free 23.26.3의 로컬 Docker에서 전체 26개 항목을 실행했고, 별도 리스너에서 설정 변경 직후의 `수동진단`과 재시작 후 설정과 권한에 따른 `양호` 및 `취약` 판정을 직접 확인했습니다.

Oracle `D-19`에서 KISA 원문 650쪽의 취약 행은 “TRUE로 설정되지 않은 경우”라고 적혀 있어 같은 표의 양호 기준과 충돌합니다. 650~651쪽의 위험 설명과 조치 사례는 OS 인증·역할 설정에 FALSE를 적용하도록 안내합니다. 이 프로젝트는 어느 인스턴스에서든 관련 값이 TRUE로 확인되면 취약, 모든 인스턴스에서 해당 설정이 비활성임을 확인하면 양호, 확인이 부족하면 수동진단으로 기록합니다. 가이드의 `REMOTE_OS_AUTHENTICATION`은 실제 Oracle 매개변수 `REMOTE_OS_AUTHENT`로 조회하며, 이 매개변수는 Oracle 21c부터 지원이 종료되었습니다. [KISA 상세가이드](https://www.kisa.or.kr/2060204/form?postSeq=22) · [Oracle의 버전별 지원 설명](https://docs.oracle.com/en/database/oracle/oracle-database/26/refrn/REMOTE_OS_ROLES.html)

MSSQL Bash 점검은 `08.DBMS/MSSQL/` 폴더를 내부 `lib/`와 함께 복사한 뒤 실행합니다. `bash D25_check.sh`는 빌드 한 항목을, `bash 08.DBMS_MSSQL_run_all.sh`는 26개 항목을 점검합니다. 전수 실행기는 자동 조회 후 부족한 승인 자료를 요청합니다. 문서의 첫 두 줄에 화면에 표시된 `CIIP:TARGET:호스트:포트:END`와 `CIIP:FIELD:자료명:END`를 쓰고 다음 줄부터 승인 값을 적으세요. 문서 경로를 입력하면 최초 보고서에 반영됩니다. Enter로 자료 입력을 건너뛸 수 있습니다.

MSSQL Bash 스크립트의 카탈로그 조회에는 `sqlcmd`가 필요합니다. `DB_HOST`와 `DB_PORT`에 대상 인스턴스의 주소와 포트를 지정합니다. 기본값은 `localhost:1433`입니다. 로컬 Docker에서 이름 해석으로 연결이 지연되면 `DB_HOST=127.0.0.1`로 설정하고 진단과 같은 인증 조건에서 `sqlcmd` 연결을 먼저 확인합니다. SQL 인증은 `DB_USER`를 지정하고 비밀번호를 `SQLCMDPASSWORD` 또는 `DB_PASSWORD` 환경 변수로 주입합니다. `DB_USER`를 생략하면 통합 인증을 사용합니다. 전체 카탈로그 가시성이 필요한 항목은 `sysadmin` 세션에서 조회합니다.

점검 호스트에서 카탈로그를 읽을 수 없으면 DBA가 승인된 별도 TCP 세션에서 자료를 수집합니다. 예를 들어 D-18은 아래와 같이 대상 데이터베이스에서 SQL을 실행합니다. 결과에는 서버 호스트명·연결 주소·포트·DB 이름·항목·완료 표식이 포함됩니다.

```bash
bash D18_check.sh --print-evidence-sql > d18.sql
sqlcmd -S tcp:db01,1433 -d Accounts -E -b -h -1 -W -w 65535 -i d18.sql -o d18.txt
DB_HOST=db01 DB_PORT=1433 bash D18_check.sh Accounts
```

자료 요청에 출력 파일의 절대 경로를 입력하거나 전체 결과를 붙여 넣은 다음 한 줄에 `.`을 입력합니다. 사전 수집했다면 `CIIP_MSSQL_CATALOG_D18`에 같은 파일 경로를 지정해도 됩니다. D-02와 D-06은 `CIIP_MSSQL_CATALOG_D02`를 함께 사용합니다. 서버 초기화나 계정·권한 변경이 끝난 뒤 수집하고 변경 이전의 출력은 다시 수집하세요. 점검 주소가 SQL Server가 보고한 호스트명 또는 연결 IP와 일치해야 하며 로컬 루프백은 점검 호스트명으로 대조합니다. DNS 별칭이나 포트 전달로 대상을 확인할 수 없으면 수동진단으로 남습니다. D-02의 승인 로그인처럼 기관 기록이 필요한 항목은 승인 자료도 제출하세요.

**PowerShell에서 DBA 조회 결과를 제출하는 경우**

MSSQL 폴더를 내부 `lib/`와 함께 복사합니다. SQL 조회 항목 19개(D-01~06·08~11·16~18·20·21·23~26)는 Bash와 같은 DBA 제출 형식을 받습니다. 예를 들어 `D18_check.ps1 -PrintEvidenceSql`로 SQL을 출력해 선택한 데이터베이스에서 실행합니다.

```powershell
$env:DB_HOST = 'db01'
$env:DB_PORT = '1433'
.\D18_check.ps1 -PrintEvidenceSql | Set-Content -Encoding UTF8 d18.sql
sqlcmd -S tcp:db01,1433 -d Accounts -E -b -h -1 -W -w 65535 -i d18.sql -o d18.txt
.\D18_check.ps1 -Database Accounts
```

화면에 파일 절대경로를 입력하거나 전체 결과를 붙여 넣고 마침표 한 줄로 마칩니다. 기관 승인 자료는 화면에 표시된 대상과 자료명 표지 두 줄을 포함한 파일로 제출합니다. `run_all.ps1`은 자동 조회를 먼저 마치고 부족한 자료를 요청합니다. D-02·06의 로그인 목록은 한 번만 제출합니다. 선택한 대상이 원격이면 D-07·13·14의 Windows 서비스·ODBC·ACL은 대상 호스트에서 따로 점검합니다.

Windows PowerShell D-07에서 `DB_HOST` 또는 `DB_PORT`를 지정하면 해당 TCP 리스너의 PID를 실행 중인 SQL Server 서비스 및 `sqlservr.exe`의 PID와 대조합니다. 이름이 여러 주소로 해석되면 모든 주소에서 같은 서비스를 확인해야 합니다. LocalSystem으로 실행되는 엔진은 취약으로 판정합니다. 다른 계정은 관리자 그룹 소속과 실제 권한을 별도로 확인하세요. 엔진이나 리스너 소유자를 확인할 수 없으면 수동진단입니다. [Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)

SQL Server 연결에는 클라이언트가 검증할 수 있는 서버 인증서를 사용합니다. 자체 서명 인증서를 사용하는 격리 로컬 시험에서만 `CIIP_MSSQL_TRUST_SERVER_CERT=1`을 지정하면 스크립트가 `sqlcmd -C`를 사용합니다. 연결 상태는 같은 옵션의 `sqlcmd`에서 `SELECT ORIGINAL_LOGIN();`으로 먼저 확인합니다.

- `D-14`에는 대상 Linux 호스트에서 확인한 주요 파일과 디렉터리의 절대 경로를 전달합니다. 기본 위치가 아닌 곳에 둔 파일은 경로를 전달해야 확인합니다. Windows 파일 및 레지스트리 ACL은 대상 호스트에서 확인합니다.
- `D-18`, `D-20`, `D-21`, `D-26`에는 대상 데이터베이스 이름을 첫 번째 인수로 전달합니다. 생략하면 `master`를 조회합니다. 사용자 데이터베이스마다 해당 항목을 실행합니다.
- Windows PowerShell의 `D-02`는 활성 서버 로그인 목록을 `CIIP_MSSQL_APPROVED_ACCOUNTS`로 지정한 UTF-8 파일과 대조합니다. 카탈로그와 대소문자까지 일치하는 로그인 이름을 한 줄에 하나씩 기록합니다.
- Windows PowerShell의 `D-04`는 서버의 지정 고정 관리자 역할 및 `CONTROL SERVER` 권한의 직접·상속 부여를 승인 목록과 대조합니다. `CIIP_MSSQL_APPROVED_ADMIN_GRANTS`에 해당 인스턴스의 UTF-8 파일을 지정합니다. 예를 들어 `sa|ROLE:sysadmin` 또는 `계정명|SYSTEM:CONTROL SERVER`를 한 줄에 하나씩 기록합니다.
- Windows PowerShell의 `D-06`은 실행 중인 SQL Server 엔진 인스턴스 하나의 활성 로그인 카탈로그를 확인합니다. `CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE`에 해당 인스턴스의 `계정명<TAB>사용 유형` UTF-8 파일을 지정합니다. 사용 유형은 `INDIVIDUAL`, `SHARED`, `NON_INTERACTIVE`, `UNKNOWN`입니다. 계정명은 카탈로그와 정확히 일치해야 합니다.
- `D-25`는 `CIIP_MSSQL_APPROVED_BUILD`에 지정된 전체 빌드 번호와 실행 빌드를 비교합니다. 벤더 보안 권고와 기관 승인 내역을 확인한 빌드를 사용합니다.
- `D-26`은 감사 대상의 구성, 활성화 및 실행 상태와 해당 대상에 연결된 활성 감사 사양을 집계합니다. 서버 속성의 로그인 감사 수준도 표시하지만 이 값만으로 판정하지 않습니다. SQL Server 2022 로컬 검증에서는 테스트 이벤트가 감사 파일에 기록된 것을 별도로 확인했습니다.

다음 내용을 `mssql-args.json`에 저장하고, `CIIP_RUN_ALL_ARGUMENTS=./mssql-args.json bash ./08.DBMS_MSSQL_run_all.sh`를 실행합니다. JSON과 텍스트 보고서는 `results/` 아래에 생성됩니다.

```json
{
  "D-14": ["/var/opt/mssql", "/var/opt/mssql/data/master.mdf"],
  "D-18": ["appdb"],
  "D-20": ["appdb"],
  "D-21": ["appdb"],
  "D-26": ["appdb"]
}
```


Windows SQL Server PowerShell 일괄 실행에서도 같은 JSON 형식을 사용합니다. D-14의 경로는 대상 Windows 호스트의 실제 경로로 지정합니다.

```powershell
$env:CIIP_RUN_ALL_ARGUMENTS = '.\mssql-windows-args.json'
.\run_all.ps1
```

```json
{"D-14":["D:\\SQL Data\\app.mdf","E:\\SQL Logs\\app.ldf"],"D-18":["App Database"]}
```

## CUBRID 계정 증적 수집

D-07은 점검할 DB 서버에서 실행하세요. 예를 들어 `CIIP_CUBRID_EVIDENCE_TARGET=target_db bash D07_check.sh`는 `cubrid server status`의 DB명·PID와 Linux 프로세스의 실행 인수·유효 UID를 대조합니다. 지정한 DB가 중지됐거나 원격에 있거나 프로세스 정보를 읽을 수 없으면 수동진단으로 기록합니다. 대상명을 생략하면 현재 호스트에서 보이는 CUBRID 데몬 전체를 점검합니다.

`08.DBMS/CUBRID/` 폴더를 내부 `lib/`와 함께 복사합니다. 로컬 대상명과 승인된 CSQL 계정을 지정하면 전수 실행기가 D-01·02·04·18에 같은 계정 목록을 사용합니다.

```bash
export CIIP_CUBRID_EVIDENCE_TARGET=target_db CIIP_CUBRID_CATALOG_USER=audit_user
bash /opt/ciip/CUBRID/08.DBMS_CUBRID_run_all.sh
```

자동 인증이 불가능하거나 별도 대상에서 조회해야 하면 DBA가 아래 명령으로 수집한 TSV를 점검 중에 붙여 넣습니다. 첫 행에는 수집된 대상 표식이 있어야 하며 입력 끝에는 한 줄에 `.`을 씁니다. 승인 계정·승인 빌드는 같은 대상 표식과 검토한 값이 들어 있는 파일의 절대경로를 입력합니다. 원본 기록이 없는 담당자 설명은 진술로 기록하고 수동진단으로 남깁니다. Enter로 건너뛰거나 EOF로 종료할 수 있습니다. 재점검은 `results/by-database/<대상>/`의 동일 항목에 연결합니다.

대상 데이터베이스의 전체 `db_user` 카탈로그를 읽을 수 있는 승인된 계정으로 증적을 수집합니다. 데이터베이스와 계정은 실제 점검 대상에 맞게 지정합니다.

```bash
umask 077
bash ./D01_check.sh --collect-account-evidence target_db dba > account_evidence.tsv
export CIIP_CUBRID_ACCOUNT_EVIDENCE="$PWD/account_evidence.tsv"
export CIIP_CUBRID_EVIDENCE_TARGET=target_db
```

수집기는 대상 카탈로그의 열을 조회해 맞는 SQL을 선택합니다. 명령이 성공한 경우에만 결과를 사용합니다. 계정 이름이 포함되므로 파일을 접근이 제한된 위치에 보관합니다. 같은 데이터베이스에서 방금 수집한 증적과 그 데이터베이스에 적용되는 승인 목록을 사용합니다. 승인 파일은 계정명을 대소문자까지 카탈로그와 같게 한 줄에 하나씩 기록합니다.

비밀번호가 설정된 계정은 터미널에서 위 명령을 실행하고 CSQL이 요청할 때 직접 입력합니다. 카탈로그 확인과 증적 조회가 별도 연결이므로 두 번 입력할 수 있습니다. 표준 출력만 파일로 리디렉션하면 입력 터미널은 유지됩니다.

`CIIP_CUBRID_EVIDENCE_TARGET`에 수집기와 동일한 `database[@host]`를 지정해야 D-01·D-02·D-04·D-18이 증적을 자동 판정에 사용합니다. 변수가 비어 있거나 정확히 일치하는 대상 행이 한 개가 아니면 수동진단으로 기록합니다. 대상 행이 없는 기존 증적은 수집기로 다시 생성하세요.

D-01·D-02·D-04·D-18은 각각 같은 `--collect-account-evidence` 옵션을 제공합니다. 네 항목 중 하나로 한 번 수집한 증적을 나머지 항목에도 사용할 수 있습니다. 함께 낸 항목의 내용이 서로 모순이면 수동진단으로 기록합니다. D-18에서 `PUBLIC` 권한의 객체 이름까지 보고서에 적으려면 `CIIP_CUBRID_PUBLIC_GRANTS`에 별도 TSV를 지정합니다. 첫 줄은 `CIIP-CUBRID<TAB>TARGET<TAB>대상`, 이후 각 줄은 `PUBLIC<TAB>객체명<TAB>권한명`이며 판정에는 쓰지 않습니다. 수집기는 `db_auth`의 열 구성을 확인해 10.x·11.0, 11.2·11.3, 11.4 형식에 맞는 내장 SQL을 선택합니다.

- `D01_check.sh`에는 `CIIP_CUBRID_ACCOUNT_EVIDENCE`를 지정합니다. DBA로 수집한 증적에서 DBA 또는 PUBLIC 비밀번호가 미설정이면 취약으로 판정합니다. 두 계정에 비밀번호가 설정된 경우에는 초기 비밀번호 변경 이력을 확인합니다.
- `D02_check.sh`에는 증적 파일과 함께 `CIIP_CUBRID_APPROVED_ACCOUNTS`에 일반 계정 승인 목록 파일의 경로를 지정합니다.
- `D04_check.sh`에는 증적 파일과 함께 `CIIP_CUBRID_APPROVED_DBA_ACCOUNTS`에 관리자 계정 승인 목록 파일의 경로를 지정합니다.
- `D-02`와 `D-04`의 양호 판정에는 수집기가 기록한 `ACCOUNT_COUNT` 행과 일치하는 전체 계정 목록이 필요합니다. 대상 행이 있는 증적에서 승인되지 않은 계정이 확인되면 취약으로 보고합니다. 승인되지 않은 계정이 없고 전체 계정 수가 확인되지 않으면 다시 수집하도록 안내합니다.
- `D14_check.sh`에는 대상 설치 경로를 `CUBRID`로 지정합니다. DB 이름을 지정하면 대상 호스트에서 서비스 계정 또는 프로세스 조회 권한으로 실행하세요. 점검기는 로컬 서버 PID의 DB 이름, 설치 디렉터리와 실행 이미지를 대조합니다. 원격 DB, 다른 설치 또는 프로세스 조회 권한 부족은 수동진단입니다. DB 이름을 생략하면 지정한 로컬 설치 경로의 파일 권한을 점검합니다. `cubrid.conf`가 `600` 또는 `640`이어도 설치·설정 디렉터리와 설정 파일의 소유자가 `root` 또는 `bin/cub_server` 소유자로 확인되어야 양호로 판정합니다. 같은 구성 디렉터리에 있는 브로커의 `cubrid_broker.conf`와 매니저의 `cm.conf`, `cm.pass`, `cmdb.pass`도 소유자와 수정 권한을 검사합니다. 매니저 계정의 비밀번호 정보와 DB 접근 권한 정보가 있는 두 파일은 설치 단위로 공유되며, 파일 내용은 읽지 않습니다. 기타 사용자에게 쓰기가 허용되면 취약, 그룹 쓰기·확장 ACL·심볼릭 링크가 있으면 수동으로 확인합니다. 실행 파일 소유자를 확인할 수 없거나 `bin` 또는 `cub_server`에 그룹·기타 사용자 쓰기 권한, 확장 ACL 또는 심볼릭 링크가 확인되면 관리자 소유권을 수동으로 확인합니다. 설치 경로의 상위 디렉터리도 실제 절대 경로 기준으로 검사합니다. 기타 사용자가 하위 경로를 교체할 수 있으면 취약으로 보고합니다. 상위 경로에 그룹 쓰기 권한, 확인되지 않은 소유자나 ACL이 있거나 경로가 심볼릭 링크를 거치면 수동으로 확인합니다. 신뢰된 소유자의 sticky 디렉터리는 하위 항목의 소유권을 함께 확인합니다.
- `D18_check.sh`에는 승인된 DBA 세션에서 수집한 증적을 지정합니다. DBA 이외의 세션은 전체 권한을 확인할 수 있는지 검증이 필요하므로 수동진단으로 보고합니다. PUBLIC에 부여된 사용자 테이블 또는 뷰 권한이 있다면 업무 승인을 확인합니다.
- `D25_check.sh`에는 벤더 권고와 대조해 승인한 빌드 문자열을 `CIIP_CUBRID_APPROVED_BUILD`에 지정합니다. 대상 서버의 실제 설치 디렉터리를 `CUBRID`로 지정하고 서비스 계정 또는 로컬 프로세스 조회 권한으로 실행하세요. Linux의 `/proc`와 시스템 `readelf` 또는 `objdump`를 이용해 서버가 사용하는 실행 파일과 엔진 라이브러리의 연결 관계 및 빌드를 확인합니다. 실행 중인 빌드가 승인값과 일치하면 양호입니다. 승인값이 다르거나 비어 있으면 공급사 보안 권고에서 해당 빌드의 패치 적용 여부를 확인하세요. 파일 교체·조회 도구 부재·대상 불일치는 수동진단입니다.

일곱 항목을 일괄 실행하려면 CUBRID 폴더에서 `bash ./08.DBMS_CUBRID_run_all.sh`를 사용합니다. 계정 증적 및 승인 목록을 지정한 상태에서 실행하면 같은 데이터베이스의 계정 결과도 포함됩니다. JSON과 텍스트 결과는 `results/YYYYMMDD/`에 저장됩니다. 스크립트 누락, 실행 오류 또는 잘못된 결과가 있으면 종료 코드는 1입니다.
