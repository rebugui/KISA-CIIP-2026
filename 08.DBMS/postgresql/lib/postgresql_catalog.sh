#!/bin/bash
# Print the same read-only SQL used by the check and validate separately collected records.
pg_catalog_item() {
    case "$1" in
        D-01|D-02|D-03|D-04|D-06|D-08|D-09|D-10|D-11|D-13|D-14|D-17|D-18|D-20|D-21|D-25|D-26) return 0 ;;
        *) return 1 ;;
    esac
}

dbms_fields() {
    pg_approval_fields "$1"
    pg_catalog_item "$1" || return 0
    local evidence="${3:-}"
    if [[ -n "${2:-}" ]]; then
        if [[ -f "$2/auto-$1" ]]; then
            evidence=$(sed -n 's/^  "command_result": "\(.*\)",$/\1/p' "$2/auto-$1")
            # The prompt decision must never match text printed by a client.
            evidence=${evidence%%'\n\n[원본 출력]\n'*}
        fi
        case "$evidence" in
            "- 기본 관리자 계정: 로그인 비활성화"*|"- 로그인 가능 계정의 비밀번호 인증 정보: "*|"- 비밀번호가 설정된 로그인 역할: "*|"비밀번호 검증자 "*|\
            "- auth_delay: "*|"- 수신 주소: "*|\
            "- PostgreSQL 서버 빌드 플랫폼: "*|"- 설정 파일: "*|\
            "- 전체 계정: "*|"- 승인 대조용 역할 목록: 조회 완료"*|"- log_statement: "*|"- PostgreSQL 서버 버전: "[0-9]*.[0-9]*) return 0 ;;
            *"- 추가 확인: 0개") return 0 ;;
        esac
    fi
    printf 'CATALOG_%s\n' "${1//-/}"
}

dbms_requires_document() { [[ "$1" != CATALOG_* ]]; }
dbms_input_guide() {
    if [[ "$2" == CATALOG_* ]]; then
        printf '대상 자산대장 또는 서버의 pg_controldata에서 독립 확인한 system_identifier를 준비하세요. CIIP_POSTGRESQL_SYSTEM_IDENTIFIER에 미리 지정할 수도 있습니다. DNS 이름 사용 시 CIIP_POSTGRESQL_SERVER_ADDRESS에 확인된 접속 IP를 지정하세요. %s_check.sh --print-evidence-sql 출력 SQL을 해당 DB의 별도 읽기 전용 DBA 세션에서 psql -XqAt -f 로 실행한 결과를 입력하세요.\n' "${1//-/}"
    else
        catalog_approval_guide "$@"
    fi
}
dbms_record_approval() {
    if [[ "$1" != CATALOG_* ]]; then catalog_approval_record "$1"; fi
}

pg_hex() { printf '%s' "$1" | od -An -v -tx1 | tr -d '[:space:]'; }
pg_version_number_query() { printf '%s\n' 'SHOW server_version_num'; }

pg_query_key() {
    printf '%s' "$1" | cksum | awk '{print $1 "-" $2}'
}

pg_print_sql() {
    local query="$1" key
    key=$(pg_query_key "$query") || return 1
    case "$query" in
        'SHOW server_version_num') query="SELECT current_setting('server_version_num')" ;;
        'SHOW server_version;') query="SELECT current_setting('server_version')" ;;
    esac
    cat <<SQL
-- Run in psql -XqAt -f with a role authorized to read these catalogs.
-- Match the cluster system_identifier to an independently verified inventory value.
\set ON_ERROR_STOP on
BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SELECT 'BEGIN|$ITEM_ID|$key|' || system_identifier || '|' ||
    coalesce(host(inet_server_addr()),'socket') || '|' || current_setting('port') || '|' ||
    encode(convert_to(current_database(),'UTF8'),'hex') || '|' ||
    CASE WHEN '$ITEM_ID' = 'D-26' AND current_user <> session_user THEN 'changed-role'
         ELSE encode(convert_to(current_user::text,'UTF8'),'hex') END FROM pg_control_system();
WITH snapshot(value) AS (
${query%;}
), rows AS (
    SELECT value::text AS value, row_number() OVER () AS n FROM snapshot
)
SELECT line FROM (
    SELECT n, CASE WHEN value IS NULL OR value ~ '[[:cntrl:]]' THEN 'INVALID'
                  ELSE 'ROW|' || value END AS line FROM rows
    UNION ALL SELECT count(*)+1, 'END|' || count(*) FROM rows
) framed ORDER BY n;
COMMIT;
SELECT 'DONE|$ITEM_ID|$key';
SQL
}

pg_export_item() {
    local object days="${CIIP_POSTGRESQL_PASSWORD_MAX_DAYS:-}"
    case "$ITEM_ID" in
        D-03)
            [[ "$days" =~ ^[1-9][0-9]{0,4}$ ]] || { echo 'CIIP_POSTGRESQL_PASSWORD_MAX_DAYS에 기관 승인 일수를 지정하세요.' >&2; return 2; }
            pg_print_sql "$(pg_item_query "$days")" ;;
        D-11|D-18|D-21)
            printf '%s\n' '-- Run separately in every connectable database, including postgres and template1. Concatenate complete outputs.'
            pg_print_sql "$(pg_database_inventory)"
            pg_print_sql "$(pg_item_query)" ;;
        D-14)
            pg_print_sql "$(pg_item_query)"
            pg_print_sql "$(pg_version_number_query)"
            pg_print_sql "$(pg_log_directory_query)"
            printf '%s\n' "SELECT current_setting('server_version_num')::integer >= 160000 AS pg16 \gset" '\if :pg16'
            pg_print_sql "$(pg_auth_paths_query)"
            printf '%s\n' '\endif' ;;
        D-17)
            local -a objects=("$@")
            if (( ! $# )); then IFS=, read -r -a objects <<< "${CIIP_POSTGRESQL_AUDIT_TABLES:-}"; fi
            (( ${#objects[@]} )) || { echo '승인된 schema.table을 인자 또는 CIIP_POSTGRESQL_AUDIT_TABLES로 지정하세요.' >&2; return 2; }
            for object in "${objects[@]}"; do
                [[ "$object" =~ ^[a-zA-Z_][a-zA-Z_0-9]{0,62}\.[a-zA-Z_][a-zA-Z_0-9]{0,62}$ ]] || return 2
                pg_print_sql "$(pg_item_query "$object")"
            done ;;
        *) pg_print_sql "$(pg_item_query)" ;;
    esac
}

pg_submission_var() { printf 'CIIP_POSTGRESQL_CATALOG_%s' "${1//-/}"; }
pg_has_submission() {
    local id="${ITEM_ID:-}" variable
    variable="CIIP_POSTGRESQL_CATALOG_${id//-/}"
    [[ -n "${!variable:-}" ]]
}

pg_scope_db() {
    case "$1" in
        D-17) printf '%s' "${CIIP_POSTGRESQL_AUDIT_DB:-postgres}" ;;
        D-20) printf '%s' "${CIIP_POSTGRES_DATABASE:-postgres}" ;;
        D-26) printf '%s' "${CIIP_POSTGRESQL_AUDIT_DATABASE:-postgres}" ;;
        *) printf '%s' postgres ;;
    esac
}

# Preserve only complete, target-bound frames. No submitted text is interpreted as SQL.
pg_validate_frames() {
    local id="$1" file="$2" database="$3" key="$4" mode="$5"
    local addr="${DB_HOST:-${PGHOST:-localhost}}" multi=0
    [[ "${CIIP_POSTGRESQL_SYSTEM_IDENTIFIER:-}" =~ ^[0-9]{1,20}$ && -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
    case "$id" in D-11|D-18|D-21) multi=1 ;; esac
    case "$addr" in
        /*) addr=socket ;;
        localhost|*:*|[0-9]*.[0-9]*.[0-9]*.[0-9]*) ;;
        *) addr="${CIIP_POSTGRESQL_SERVER_ADDRESS:-${PGHOSTADDR:-}}" ;;
    esac
    [[ -n "$addr" ]] || return 1
    LC_ALL=C awk -F '|' -v id="$id" -v cluster="${CIIP_POSTGRESQL_SYSTEM_IDENTIFIER}" \
        -v port="${DB_PORT:-5432}" -v addr="$addr" -v db="$(pg_hex "$database")" \
        -v role="$(pg_hex "${DB_ADMIN_USER:-postgres}")" -v key="$key" -v mode="$mode" -v multi="$multi" '
        function fail() { bad=1; exit 1 }
        { sub(/\r$/, ""); if ($0 ~ /[[:cntrl:]]/) fail() }
        $1 == "BEGIN" {
            if (opened || ended || NF != 8 || $2 != id || $3 !~ /^[0-9]+-[0-9]+$/ ||
                ("i" $4) != ("i" cluster) || ("p" $6) != ("p" port) ||
                ($5 != addr && !(addr=="localhost" && ($5=="socket" || $5=="127.0.0.1" || $5=="::1"))) ||
                $7 !~ /^[a-f0-9]+$/ || $8 !~ /^[a-f0-9]+$/ || (id=="D-26" && ("x" $8)!=("x" role)) ||
                (!multi && ("x" $7)!=("x" db)) || seen[$3 SUBSEP $7]++) fail()
            framekey=$3; selected=(("x" $7)==("x" db) && $3==key); opened=1; count=0; next
        }
        opened && index($0,"ROW|")==1 { count++; if (selected) print substr($0,5); next }
        $1 == "END" {
            if (!opened || NF!=2 || $2 !~ /^(0|[1-9][0-9]*)$/ || count!=$2) fail()
            ended=1; opened=0; next
        }
        $1 == "DONE" {
            if (!ended || NF!=3 || $2!=id || $3!=framekey) fail()
            if (selected) matched++
            frames++; ended=0; next
        }
        { fail() }
        END { if (bad || opened || ended || !frames || (mode=="read" && matched!=1)) exit 1 }
    ' "$file"
}

dbms_extract() {
    if [[ "$1" == CATALOG_D[0-9][0-9] ]]; then
        local id="D-${1#CATALOG_D}"
        local expected="${CIIP_POSTGRESQL_SYSTEM_IDENTIFIER:-}"
        if [[ -z "$expected" ]]; then
            printf '별도로 확인한 대상 PostgreSQL system_identifier를 입력하세요. Enter로 이 자료의 적용을 건너뜁니다.\n' >&2 || :
            if ! IFS= read -r expected; then CIIP_INPUT_ENDED=1; return 1; fi
            [[ "$expected" =~ ^[0-9]{1,20}$ ]] || return 1
        fi
        CIIP_POSTGRESQL_SYSTEM_IDENTIFIER="$expected" pg_validate_frames "$id" "$2" "$(pg_scope_db "$id")" '' check >/dev/null || return 1
        export CIIP_POSTGRESQL_SYSTEM_IDENTIFIER="$expected"
        dbms_target || return 1
        cat -- "$2"
    else
        catalog_approval_extract "$@"
    fi
}

pg_catalog_read() {
    local database="$1" variable query
    shift
    if ! pg_has_submission; then
        if ! command -v psql >/dev/null 2>&1; then
            command_none "psql 명령 없음"
            command psql "$@"; return
        fi
        local -a settings=()
        if [[ -n "${PGDATABASE:-}" && "$PGDATABASE" == "$database" ]]; then
            settings+=("PGDATABASE=$database")
        fi
        if [[ -n "${PGCONNECT_TIMEOUT:-}" ]]; then settings+=("PGCONNECT_TIMEOUT=$PGCONNECT_TIMEOUT"); fi
        dbms_client_exec PGPASSWORD "" ${settings[@]+"${settings[@]}"} command psql "$@"
        return
    fi
    variable=$(pg_submission_var "$ITEM_ID")
    dbms_submission "${!variable}"
    query="${!#}"
    pg_validate_frames "$ITEM_ID" "${!variable}" "$database" "$(pg_query_key "$query")" read
}

pg_save_catalog_result() {
    if pg_has_submission; then
        command_none "별도 DBA 세션에서 제출한 PostgreSQL 조회 결과 대조"
    elif [[ "$6" != "- psql: 명령 없음" && -s "${CIIP_COMMAND_LOG:-}.reason" ]] &&
        ! command -v psql >/dev/null 2>&1; then
        set -- "${@:1:5}" "$6${6:+$'\n'}- psql: 명령 없음" "${@:7}"
    fi
    if [[ -n "${pg_missing_ready:-}" ]]; then
        set -- "${@:1:5}" "$6${6:+$'\n'}- pg_isready: 명령 없음" "${@:7}"
    fi
    catalog_save_result "${@:1:6}" "" "${@:8}"
}
