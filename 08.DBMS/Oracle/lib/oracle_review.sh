#!/bin/bash
DBMS_PRODUCT=ORACLE
source "$SCRIPT_DIR/lib/catalog_review.sh" || return 1
source "$SCRIPT_DIR/lib/oracle_client.sh" || return 1
oracle_batch_note=""
oracle_batch_code=""
if [[ "${1:-}" != --print-evidence-sql && "${1:-}" != --print-sql ]]; then
    command_log_start
    if [[ "${DBMS_RUNALL_MODE:-}" == 1 && "${BASH_SOURCE[1]:-}" =~ /(D[0-9][0-9])_check\.sh$ ]]; then
        oracle_batch_evidence "${BASH_REMATCH[1]}"
    fi
fi

catalog_endpoint() {
    local host="${DBMS_HOST:-${ORACLE_HOST:-localhost}}" port="${DBMS_PORT:-${ORACLE_PORT:-1521}}"
    local service="${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}"
    [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ && "$port" =~ ^[0-9]{1,5}$ &&
       "$service" =~ ^[A-Za-z0-9_.-]*$ ]] || return 1
    (( 10#$port > 0 && 10#$port <= 65535 )) || return 1
    printf '%s:%d/%s' "$host" "$((10#$port))" "${service:-?}"
}

oracle_catalog_item() {
    case "$1" in
        D-01|D-02|D-03|D-04|D-05|D-06|D-08|D-09|D-11|D-13|D-14|D-17|D-18|D-19|D-20|D-21|D-22|D-25|D-26) return 0 ;;
        *) return 1 ;;
    esac
}

# D-04 and D-25 carry their SYS query version in the item rows.
oracle_needs_source_header() {
    case "$1" in
        CATALOG_D04|CATALOG_D25) return 1 ;;
        CATALOG_D*) return 0 ;;
        *) return 1 ;;
    esac
}

dbms_ask_target() {
    local target
    [[ -z "${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}" ]] || return 0
    printf '%s\n' '조회할 Oracle 접속 대상을 host:port/service 형식으로 입력하세요. Enter로 대상 지정을 생략합니다.' >&2 || :
    if ! IFS= read -r target; then CIIP_INPUT_ENDED=1; return 0; fi
    [[ "$target" =~ ^([A-Za-z0-9][A-Za-z0-9.-]*):([0-9]{1,5})/([A-Za-z0-9_.-]+)$ ]] || return 0
    local host="${BASH_REMATCH[1]}" port="${BASH_REMATCH[2]}" service="${BASH_REMATCH[3]}"
    (( 10#$port > 0 && 10#$port <= 65535 )) || return 0
    export DBMS_HOST="$host" DBMS_PORT="$port" DBMS_SID="$service"
    dbms_target
}

dbms_fields() {
    [[ -n "${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}" ]] || return 0
    oracle_catalog_item "$1" || return 0
    if [[ "$1" == D-14 ]] && ! oracle_is_local_host; then return 0; fi
    case "$1" in
        D-02) echo APPROVED_ACCOUNTS ;;
        D-03) echo PASSWORD_POLICY_MAX_DAYS PASSWORD_POLICY_APPROVED_FUNCTIONS ;;
        D-04) echo APPROVED_ADMIN_GRANTS ;;
        D-06) echo ACCOUNT_USAGE_EVIDENCE ;;
        D-17) echo APPROVED_AUDIT_ACCOUNTS ;;
        D-20) echo APPROVED_OBJECT_OWNERS ;;
        D-21) echo APPROVED_GRANT_OPTION ;;
        D-25) echo APPROVED_BUILD ;;
        D-26) echo REQUIRED_AUDIT_RULES ;;
    esac
    printf 'CATALOG_%s\n' "${1//-/}"
}

dbms_requires_document() { [[ "$1" != CATALOG_* ]]; }

oracle_export_sql() {
    local item="$1"
    oracle_catalog_item "$item" && [[ -n "${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}" ]] || return 1
    printf '%s\n' 'WHENEVER SQLERROR EXIT FAILURE' 'WHENEVER OSERROR EXIT FAILURE' \
        'SET ECHO OFF FEEDBACK OFF HEADING OFF PAGESIZE 0 LINESIZE 32767 VERIFY OFF TRIMSPOOL ON TRIMOUT ON'
    printf 'PROMPT CIIP:TARGET:%s:END\nPROMPT CIIP:FIELD:CATALOG_%s:END\n' "$DBMS_TARGET" "${item//-/}"
    printf '%s\n' 'SET DEFINE ON' 'PROMPT CIIP:CONNECT:&_CONNECT_IDENTIFIER.:END' 'SET DEFINE OFF'
    printf "%s\n" "SELECT 'CIIP:SERVICE:' || SYS_CONTEXT('USERENV','SERVICE_NAME') || ':END' FROM SYS.DUAL;"
    if oracle_needs_source_header "CATALOG_${item//-/}"; then
        printf '%s\n' 'PROMPT CIIP:SOURCE:SYS-CATALOG:END'
    fi
    bash "$SCRIPT_DIR/${item//-/}_check.sh" --print-sql || return 1
    printf 'PROMPT CIIP:COMPLETE:%s:END\n' "${item//-/}"
}

dbms_input_guide() {
    if [[ "$2" == CATALOG_* ]]; then
        printf 'SQL*Plus에서 //%s 주소로 접속한 DBA가 아래 SQL 전체를 실행한 출력(첫 표지~완료 표지)을 제출하세요.\n' "$DBMS_TARGET"
        oracle_export_sql "$1"
    else
        printf '기관 승인 문서 첫 두 줄과 자료 형식\nCIIP:TARGET:%s:END\nCIIP:FIELD:%s:END\n' "$DBMS_TARGET" "$2"
        case "$2" in
            APPROVED_BUILD) echo '기관이 승인한 Oracle 전체 빌드 번호 한 줄' ;;
            PASSWORD_POLICY_MAX_DAYS) echo '기관이 승인한 최대 암호 사용 일수 한 줄' ;;
            ACCOUNT_USAGE_EVIDENCE) echo '계정과 사용 구분(INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN)을 탭으로 구분' ;;
            REQUIRED_AUDIT_RULES) echo '정책|행위|성공감사|실패감사를 한 줄씩 입력. 예: TEST_POLICY|CREATE TABLE|YES|YES' ;;
            PASSWORD_POLICY_APPROVED_FUNCTIONS) echo '승인된 암호 검증 함수 이름을 한 줄씩 입력. 예: ORA12C_VERIFY_FUNCTION' ;;
            APPROVED_ADMIN_GRANTS) echo '계정|권한 유형:권한 이름을 한 줄씩 입력. 예: SYS|SYSTEM:SYSDBA' ;;
            *) echo '기관이 승인한 Oracle 계정 이름을 한 줄에 하나씩 입력' ;;
        esac
    fi
}

oracle_read_evidence() {
    local field="$1" file="$2" mode="$3" row="${1#CATALOG_}" needs_source=0
    if oracle_needs_source_header "$field"; then needs_source=1; fi
    if [[ -f "$file" && ( -z "${CIIP_ORACLE_NATIVE_DIRECTORY:-}" || "$file" != "$CIIP_ORACLE_NATIVE_DIRECTORY"/* ) ]]; then
        dbms_submission "$file"
    fi
    [[ "$row" != D06 ]] || row=D02
    ORACLE_DOC_TARGET="$DBMS_TARGET" ORACLE_DOC_FIELD="$field" ORACLE_DOC_ROW="$row" \
    ORACLE_NEEDS_SOURCE="$needs_source" ORACLE_READ_MODE="$mode" ORACLE_READ_SERVICE="${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}" LC_ALL=C awk '
        BEGIN { needs_source=ENVIRON["ORACLE_NEEDS_SOURCE"]; mode=ENVIRON["ORACLE_READ_MODE"]; service=ENVIRON["ORACLE_READ_SERVICE"] }
        { sub(/\r$/, ""); if ($0 ~ /^[[:space:]]*$/) next; line++ }
        line == 1 { if ($0 != "CIIP:TARGET:" ENVIRON["ORACLE_DOC_TARGET"] ":END") exit 1; next }
        line == 2 { if ($0 != "CIIP:FIELD:" ENVIRON["ORACLE_DOC_FIELD"] ":END") exit 1; next }
        ENVIRON["ORACLE_DOC_FIELD"] !~ /^CATALOG_/ {
            if (/^CIIP:(TARGET|FIELD):/) exit 1
            payload++; print; next
        }
        line == 3 {
            actual=tolower($0); sub(/^ciip:connect:\/\//, "ciip:connect:", actual)
            if (actual != "ciip:connect:" tolower(ENVIRON["ORACLE_DOC_TARGET"]) ":end") exit 1
            next
        }
        line == 4 {
            if (tolower($0) != "ciip:service:" tolower(service) ":end") exit 1
            next
        }
        /^CIIP:SOURCE:/ {
            if (!needs_source || line != 5 || $0 != "CIIP:SOURCE:SYS-CATALOG:END") exit 1
            source_seen=1; next
        }
        /^CIIP:COMPLETE:/ {
            if (done || $0 != "CIIP:COMPLETE:" substr(ENVIRON["ORACLE_DOC_FIELD"], 9) ":END") exit 1
            done=1; next
        }
        {
            if (done || index($0, "CIIP:" ENVIRON["ORACLE_DOC_ROW"] ":") != 1 || $0 !~ /:END$/) exit 1
            payload++; if (mode == "rows" && (!needs_source || source_seen)) print
        }
        END {
            if (!payload || (ENVIRON["ORACLE_DOC_FIELD"] ~ /^CATALOG_/ && !done)) exit 1
            if (mode == "rows" && needs_source && !source_seen) exit 1
            if (mode == "legacy-count") {
                if (!needs_source || source_seen) exit 1
                print payload
            }
        }
    ' "$file"
}

dbms_extract() {
    if [[ "$1" == CATALOG_* ]]; then
        oracle_read_evidence "$1" "$2" validate && cat "$2"
    else
        oracle_read_evidence "$1" "$2" rows
    fi
}

dbms_record_approval() {
    if [[ "$1" == CATALOG_* ]]; then
        export CIIP_ORACLE_SUBMITTED_CATALOG="$1"
    else
        CIIP_CATALOG_APPROVAL_FIELDS="${CIIP_CATALOG_APPROVAL_FIELDS:+$CIIP_CATALOG_APPROVAL_FIELDS, }$1"
        export CIIP_CATALOG_APPROVAL_FIELDS
    fi
}

oracle_scope_cdb_sql() {
    printf '%s\n' 'SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 200' \
        "SELECT 'CIIP:SCOPE:PING:END' FROM SYS.DUAL;" \
        "SELECT 'CIIP:SCOPE:CDB:' || value || ':END' FROM SYS.V_\$PARAMETER WHERE name = 'enable_pluggable_database';" \
        "SELECT 'CIIP:SCOPE:CHECKED:END' FROM SYS.DUAL;"
}

oracle_scope_pdb_sql() {
    printf '%s\n' 'SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 200' \
        "SELECT 'CIIP:SCOPE:PDBS:' || COUNT(*) || ':END' FROM SYS.V_\$PDBS WHERE name <> 'PDB\$SEED' AND SYS_CONTEXT('USERENV', 'CON_NAME') = 'CDB\$ROOT';" \
        "SELECT 'CIIP:SCOPE:HIDDEN:END' FROM SYS.DUAL WHERE SYS_CONTEXT('USERENV', 'CON_NAME') = 'CDB\$ROOT' AND NOT EXISTS (SELECT 1 FROM SYS.V_\$PDBS WHERE name = 'PDB\$SEED');"
}

dbms_unchecked_targets() {
    local rows
    case "$1" in
        D-10|D-12|D-15)
            [[ -z "${CIIP_ORACLE_LISTENER:-}" ]] || return 0
            dbms_other_processes 'Oracle 리스너' '^tnslsnr$' ;;
        D-14)
            rows=$(dbms_other_processes 'Oracle 인스턴스(설치 홈)' '^ora_pmon_') || return 1
            [[ -z "$rows" ]] || printf '%s 각 설치 홈과 인스턴스의 주요 파일 권한을 확인하세요.' "${rows% 대상을 각각 지정해 확인하세요.}" ;;
        D-01|D-02|D-03|D-04|D-05|D-06|D-08|D-09|D-11|D-17|D-18|D-20|D-21|D-22|D-25|D-26)
            # Submitted rows alone cannot show whether other PDBs exist.
            local submitted_only='DBA 제출 자료만으로는 다른 PDB와 데이터베이스를 확인할 수 없습니다.'
            if [[ -z "${DBMS_PASSWORD:-${ORACLE_PASSWORD:-}}" ]] || ! command -v sqlplus >/dev/null 2>&1; then
                printf '%s' "$submitted_only"
                return 0
            fi
            if ! rows=$(run_oracle_live_sql oracle_scope_cdb_sql); then
                # Without the ping row the server was not reached, so submitted rows were judged.
                local field="CATALOG_${1//-/}" var="CIIP_ORACLE_CATALOG_${1//-/}" input
                input=${!var:-}
                [[ "$rows" != *CIIP:SCOPE:PING:END* && -f "$input" &&
                   "$input" != "${CIIP_ORACLE_NATIVE_DIRECTORY:-}/native-$field" ]] || return 1
                printf '%s' "$submitted_only"
                return 0
            fi
            rows=$(tr -d ' \t\r' <<< "$rows")
            [[ "$rows" == *CIIP:SCOPE:CHECKED:END* ]] || return 1
            [[ "$rows" == *CIIP:SCOPE:CDB:TRUE:END* ]] || return 0
            rows=$(run_oracle_live_sql oracle_scope_pdb_sql) || return 1
            rows=$(tr -d ' \t\r' <<< "$rows")
            [[ "$rows" =~ CIIP:SCOPE:PDBS:([0-9]+):END ]] || return 1
            if (( BASH_REMATCH[1] > 0 )); then
                printf 'CDB 루트만 점검했습니다. 점검하지 않은 PDB가 %s개 있습니다.' "${BASH_REMATCH[1]}"
            elif [[ "$rows" == *CIIP:SCOPE:HIDDEN:END* ]]; then
                printf '접속 계정에 PDB 목록(PDB$SEED 포함)이 보이지 않아 다른 PDB의 존재 여부를 확인하지 못했습니다.'
            fi ;;
    esac
}

# Names behind the counts of a direct query. They are shown only and never change the result.
oracle_names_sql() {
    printf 'SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767\n'
    case "$oracle_names_item" in
        D-01) cat <<'ORACLE_SQL'
SELECT 'CIIP:NAME:' || d.username || ' (' || NVL(u.account_status, 'UNKNOWN') || '):END'
FROM sys.dba_users_with_defpwd d LEFT JOIN sys.dba_users u ON u.username = d.username
WHERE u.account_status IS NULL OR NOT REGEXP_LIKE(u.account_status, '(^| & )LOCKED( & |$)')
ORDER BY d.username;
ORACLE_SQL
            ;;
        D-05|D-09) cat <<'ORACLE_SQL'
WITH limits AS (
    SELECT profile,
           MAX(CASE WHEN resource_name = 'PASSWORD_REUSE_TIME' THEN limit END) AS reuse_time,
           MAX(CASE WHEN resource_name = 'PASSWORD_REUSE_MAX' THEN limit END) AS reuse_max,
           MAX(CASE WHEN resource_name = 'FAILED_LOGIN_ATTEMPTS' THEN limit END) AS attempts,
           MAX(CASE WHEN resource_name = 'PASSWORD_LOCK_TIME' THEN limit END) AS lock_time
    FROM sys.dba_profiles WHERE resource_type = 'PASSWORD' GROUP BY profile
), settings AS (
    SELECT u.username, u.profile, u.authentication_type AS auth,
           CASE WHEN p.reuse_time = 'DEFAULT' THEN d.reuse_time ELSE p.reuse_time END AS reuse_time,
           CASE WHEN p.reuse_max = 'DEFAULT' THEN d.reuse_max ELSE p.reuse_max END AS reuse_max,
           CASE WHEN p.attempts = 'DEFAULT' THEN d.attempts ELSE p.attempts END AS attempts,
           CASE WHEN p.lock_time = 'DEFAULT' THEN d.lock_time ELSE p.lock_time END AS lock_time
    FROM sys.dba_users u
    LEFT JOIN limits p ON p.profile = u.profile
    LEFT JOIN limits d ON d.profile = 'DEFAULT'
    WHERE u.account_status NOT LIKE '%LOCKED%' OR u.account_status LIKE '%LOCKED(TIMED)%'
)
ORACLE_SQL
            if [[ "$oracle_names_item" == D-05 ]]; then cat <<'ORACLE_SQL'
SELECT 'CIIP:NAME:' || username || ' (PROFILE=' || profile || ', AUTHENTICATION_TYPE=' || auth ||
       ', PASSWORD_REUSE_TIME=' || reuse_time || ', PASSWORD_REUSE_MAX=' || reuse_max || '):END'
FROM settings
WHERE auth <> 'NONE' AND CASE
    WHEN auth = 'PASSWORD'
     AND ((REGEXP_LIKE(reuse_max, '^[0-9]+$') AND REGEXP_LIKE(reuse_max, '[1-9]'))
          OR (REGEXP_LIKE(reuse_time, '^[0-9]*([.,][0-9]+)?$') AND REGEXP_LIKE(reuse_time, '[1-9]')))
     AND (reuse_time = 'UNLIMITED' OR REGEXP_LIKE(reuse_time, '^([0-9]+([.,][0-9]+)?|[.,][0-9]+)$'))
     AND (reuse_max = 'UNLIMITED' OR REGEXP_LIKE(reuse_max, '^[0-9]+$')) THEN 1 END IS NULL
ORDER BY username;
ORACLE_SQL
            else cat <<'ORACLE_SQL'
SELECT 'CIIP:NAME:' || username || ' (PROFILE=' || profile || ', FAILED_LOGIN_ATTEMPTS=' || attempts ||
       ', PASSWORD_LOCK_TIME=' || lock_time || '):END'
FROM settings
WHERE auth = 'PASSWORD' AND CASE
    WHEN REGEXP_LIKE(TRIM(attempts), '^[1-9][0-9]*$')
     AND (lock_time = 'UNLIMITED' OR
          REGEXP_LIKE(TRIM(lock_time), '^([1-9][0-9]*([.,][0-9]+)?|0?[.,][0-9]*[1-9][0-9]*)$')) THEN 1 END IS NULL
ORDER BY username;
ORACLE_SQL
            fi ;;
        D-08) cat <<'ORACLE_SQL'
SELECT 'CIIP:NAME:' || username || ' (PASSWORD_VERSIONS=' || TRIM(password_versions) || '):END'
FROM sys.dba_users
WHERE authentication_type = 'PASSWORD' AND NVL(TRIM(password_versions), '-') <> '12C'
  AND (account_status NOT LIKE '%LOCKED%' OR account_status LIKE '%LOCKED(TIMED)%')
ORDER BY username;
ORACLE_SQL
            ;;
        D-11)
            # The same rows as the count, so the exclusions stay in one place.
            query_system_object_grants | awk '
                /^SELECT .CIIP:D11:. [|][|] COUNT/ {
                    print "SELECT \047CIIP:NAME:\047 || grantee || \047 \047 || privilege || \047 \047 || owner || \047.\047 || table_name || \047:END\047"; next }
                /^UNION ALL/ { print ";"; exit }
                !/^SET / { print }' ;;
        D-18) cat <<'ORACLE_SQL'
SELECT DISTINCT 'CIIP:NAME:' || granted_role || ' (' || grantee || '):END'
FROM sys.dba_role_privs START WITH grantee = 'PUBLIC' CONNECT BY NOCYCLE PRIOR granted_role = grantee;
ORACLE_SQL
            ;;
        D-19) cat <<'ORACLE_SQL'
SELECT 'CIIP:NAME:' || p.inst_id || ' ' || p.name || '=' || p.value || ':END'
FROM sys.gv_$system_parameter p
WHERE p.name IN ('os_roles', 'remote_os_roles', 'remote_os_authent') ORDER BY p.inst_id, p.name;
ORACLE_SQL
            ;;
        D-21)
            # The same rows as the count, with the privilege and object to revoke.
            query_grant_option_inventory | awk '
                { sub(/SELECT owner, grantee FROM/, "SELECT owner, grantee, table_name, privilege FROM")
                  sub(/SELECT DISTINCT p[.]grantee$/, "SELECT DISTINCT p.grantee, p.privilege, p.owner, p.table_name") }
                /^SELECT .CIIP:D21:COUNT:/ {
                    print "SELECT \047CIIP:NAME:\047 || grantee || \047 \047 || privilege || \047 \047 || owner || \047.\047 || table_name || \047:END\047"
                    print "FROM direct_grantees ORDER BY 1;"; exit }
                !/^SET / { print }' ;;
        D-25) cat <<'ORACLE_SQL'
SELECT 'CIIP:NAME:' || patch_id || ' ' || action || ' ' || status || ' ' || TO_CHAR(action_time, 'YYYY-MM-DD') || ':END'
FROM sys.dba_registry_sqlpatch ORDER BY action_time;
ORACLE_SQL
            ;;
    esac
}

oracle_item_names() {
    local oracle_names_item="$1" rows line display label
    rows=$(run_oracle_live_sql oracle_names_sql) || return 1
    case "$1" in
        D-11) label="부여된 권한" ;;
        D-18) label="PUBLIC에 부여된 역할(부여 대상)" ;;
        D-19) label="인스턴스별 설정" ;;
        D-21) label="재부여할 수 있는 권한(계정 권한 객체)" ;;
        D-25) label="SQL 패치 이력" ;;
        # The rows show each value, so an unconfirmed account is not mistaken for a violation.
        *) label="위반 또는 확인 필요 계정" ;;
    esac
    while IFS= read -r line; do
        line="${line%"${line##*[![:space:]]}"}"
        [[ "$line" == CIIP:NAME:*:END ]] || continue
        line="${line#CIIP:NAME:}"
        ciip_display_name display "${line%:END}"
        printf '\n- %s: %s' "$label" "$display"
    done <<< "$rows"
}

oracle_save_result() {
    local oracle_verified_probe=""
    if [[ "$4" == MANUAL && -z "${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}" ]] &&
       oracle_catalog_item "$1" && ! is_runall_mode; then
        dbms_ask_target
        if [[ -n "${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}" ]]; then
            command_log_clear
            bash "$SCRIPT_DIR/${1//-/}_check.sh" ${catalog_arguments[@]+"${catalog_arguments[@]}"}
            exit "$?"
        fi
    fi
    if [[ "$4" == MANUAL && -z "${CIIP_CATALOG_REVIEWED:-}" && -n "${DBMS_PASSWORD:-${ORACLE_PASSWORD:-}}" ]] &&
       ! is_runall_mode && oracle_catalog_item "$1"; then
        local field="CATALOG_${1//-/}" var="CIIP_ORACLE_CATALOG_${1//-/}" transcript
        local -a oracle_probe_items=("$1")
        if [[ -z "${!var:-}" ]] && transcript=$(run_oracle_live_sql oracle_probe_sql) &&
           oracle_read_evidence "$field" /dev/stdin validate <<< "$transcript"; then
            # The product client can obtain these rows on its own for the policy recheck.
            if dbms_reference_track && oracle_read_evidence "$field" /dev/stdin rows <<< "$transcript" >/dev/null; then
                oracle_verified_probe="$var"
            fi
            export "$var=native-query-available"
        fi
    fi
    local -a record=("$@")
    local field="CATALOG_${1//-/}" var="CIIP_ORACLE_CATALOG_${1//-/}" file count
    file=${!var:-}
    case "$1" in
        D-01|D-05|D-08|D-09|D-11|D-18|D-19|D-21|D-25)
            if [[ -n "$file" && -s "${CIIP_COMMAND_LOG:-}.submissions" ]] &&
               grep -Fxq "제출 자료: $file" "${CIIP_COMMAND_LOG}.submissions" &&
               [[ "${record[5]}" != *"확인 불가"* ]]; then
                if [[ "$1" != D-21 ]]; then record[5]+=$'\n- 집계만 제출됨. 이름은 제출 자료에 없음'
                elif [[ "$4" != GOOD ]]; then record[5]+=$'\n- 재부여할 수 있는 권한과 객체: 제출 자료에 없음'; fi
            elif [[ "$4" != GOOD && -n "${DBMS_PASSWORD:-${ORACLE_PASSWORD:-}}" && "${record[5]}" != *"확인 불가"* ]]; then
                local names
                if names=$(oracle_item_names "$1"); then record[5]+="$names"
                else record[5]+=$'\n- 상세 이름: 조회하지 못함'; fi
            fi ;;
    esac
    if [[ -f "$file" && -r "$file" && ! -L "$file" ]] && oracle_needs_source_header "$field" &&
       count=$(oracle_read_evidence "$field" "$file" legacy-count); then
        record[5]+="${record[5]:+$'\n'}- 구형 DBA 자료: $DBMS_TARGET / $field / ${count}행 (조회 출처 미확인)"
        if [[ "$4" == MANUAL ]]; then
            record[4]+=" 구형 DBA 자료는 조회 객체의 소유자를 식별할 수 없습니다. 현재 항목의 --print-evidence-sql로 재수집하세요."
        fi
    fi
    if [[ -n "${CIIP_ORACLE_SUBMITTED_CATALOG:-}" ]]; then
        record[5]+="${record[5]:+$'\n'}- DBA 제출 SQL 조회 자료: $DBMS_TARGET / $CIIP_ORACLE_SUBMITTED_CATALOG"
    fi
    if [[ -n "$oracle_batch_note" ]]; then record[5]+="${record[5]:+$'\n'}$oracle_batch_note"; fi
    if oracle_catalog_item "$1" && ! command -v sqlplus >/dev/null 2>&1; then
        record[5]+="${record[5]:+$'\n'}- sqlplus: 명령 없음"
    fi
    record[6]=""
    catalog_save_result "${record[@]}"
}
dbms_target || { command_log_clear; return 1; }

oracle_listener_status() {
    if ! command -v lsnrctl >/dev/null 2>&1; then
        command_none "lsnrctl 명령 없음"
        return 127
    fi
    command_exec LC_ALL=C lsnrctl status "$1"
}

# Compare the last change of file $2 with the start time in the lsnrctl output $1.
# Sets listener_file_age to before, after, zone or unknown, and listener_file_mtime_before.
# The change time counts too: cp -p and touch can set an old modification time.
# A link on the path can be pointed at an old file after the start, so its own time counts as well.
oracle_listener_file_age() {
    local start start_epoch="" times uptime now changed margin=86400 path link target steps=0
    local -a paths
    listener_file_age=unknown listener_file_mtime_before=0
    start="$(sed -n 's/^Start Date[[:blank:]][[:blank:]]*\([0-9]\{2\}-[A-Z]\{3\}-[0-9]\{4\} [0-9]\{2\}:[0-9]\{2\}:[0-9]\{2\}\)[[:blank:]]*$/\1/p' <<< "$1")"
    if [[ -n "$start" ]]; then
        start_epoch="$(command_exec LC_ALL=C date -d "$start" +%s 2>/dev/null ||
                       command_exec LC_ALL=C date -j -f '%d-%b-%Y %H:%M:%S' "$start" +%s 2>/dev/null)" || start_epoch=""
    fi
    times="$(command_exec stat -Lc '%Y %Z' -- "$2" 2>/dev/null ||
             command_exec stat -Lf '%m %c' "$2" 2>/dev/null)" || times=""
    [[ "$start_epoch" =~ ^[0-9]+$ && "$times" =~ ^([0-9]+)\ ([0-9]+)$ ]] || return 0
    changed="${BASH_REMATCH[2]}"
    (( BASH_REMATCH[1] >= start_epoch )) || listener_file_mtime_before=1
    (( BASH_REMATCH[1] <= changed )) || changed="${BASH_REMATCH[1]}"
    paths=("$2")
    while (( ${#paths[@]} && steps < 200 )); do
        steps=$((steps + 1))
        path="${paths[${#paths[@]}-1]}"
        unset "paths[${#paths[@]}-1]"
        while [[ "$path" == *//* ]]; do path="${path%%//*}/${path#*//}"; done
        path="${path%/}"
        [[ "$path" == */* ]] || continue
        if [[ -L "$path" ]]; then
            link="$(command_exec stat -c '%Z' -- "$path" 2>/dev/null || command_exec stat -f '%c' "$path" 2>/dev/null)" || link=""
            target="$(readlink "$path" 2>/dev/null)" || target=""
            if [[ ! "$link" =~ ^[0-9]+$ || -z "$target" ]]; then listener_file_mtime_before=0; return 0; fi
            if (( link >= start_epoch )); then listener_file_mtime_before=0; fi
            (( link <= changed )) || changed="$link"
            [[ "$target" == /* ]] || target="${path%/*}/$target"
            paths+=("$target")
        fi
        paths+=("${path%/*}")
    done
    # Too many links to follow means the comparison stays unknown.
    if (( ${#paths[@]} )); then listener_file_mtime_before=0; return 0; fi
    # The start date has no time zone. The uptime shows whether it was read in the right one.
    uptime="$(sed -n 's/^Uptime[[:blank:]][[:blank:]]*\([0-9]\{1,6\}\) days* \([0-9]\{1,2\}\) hr[.]* \([0-9]\{1,2\}\) min[.]* \([0-9]\{1,2\}\) sec.*$/\1 \2 \3 \4/p' <<< "$1")"
    if [[ "$uptime" =~ ^([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([0-9]+)$ ]]; then
        uptime=$(( 10#${BASH_REMATCH[1]}*86400 + 10#${BASH_REMATCH[2]}*3600 + 10#${BASH_REMATCH[3]}*60 + 10#${BASH_REMATCH[4]} ))
        now="$(command_exec date +%s 2>/dev/null)" || now=""
        if [[ "$now" =~ ^[0-9]+$ ]] && (( now-uptime-start_epoch >= -120 && now-uptime-start_epoch <= 120 )); then margin=0; fi
    fi
    if (( changed > start_epoch-margin && changed < start_epoch+margin )); then listener_file_age=zone
    elif (( changed >= start_epoch )); then listener_file_age=after
    else listener_file_age=before; fi
}

oracle_local_hostname() {
    local identity
    identity="$(command_exec hostname 2>/dev/null)" || identity="$(command_exec uname -n 2>/dev/null)" || return 1
    [[ -n "$identity" ]] || return 1
    printf '%s\n' "$identity"
}

oracle_is_local_host() {
    local host="${DBMS_HOST:-${ORACLE_HOST:-localhost}}" identity
    case "$host" in localhost|127.0.0.1) return 0 ;; esac
    if identity="$(oracle_local_hostname)" && [[ "$host" == "$identity" ]]; then return 0; fi
    identity="$(command_exec hostname -f 2>/dev/null)" && [[ -n "$identity" && "$host" == "$identity" ]]
}

oracle_require_local_host() {
    oracle_is_local_host && return 0
    local host="${DBMS_HOST:-${ORACLE_HOST:-localhost}}"
    local detail
    case "$ITEM_ID" in
        D-07) detail='대상 DB의 PMON 및 서비스 프로세스 소유자' ;;
        D-10) detail='대상 리스너의 수신 주소와 접속 제한 정책' ;;
        D-12) detail='대상 리스너의 관리 접근 인증 설정' ;;
        D-14) detail='대상 Oracle 설정·데이터 파일 및 상위 디렉터리 권한' ;;
        D-15) detail='대상 리스너 구성 파일의 소유자와 접근 권한' ;;
    esac
    save_dual_result "$ITEM_ID" "$ITEM_NAME" 수동진단 MANUAL \
        "대상 Oracle 서버에서 $detail 항목을 확인하세요." \
        "- DB 연결 대상: $host"$'\n'"- 대상 서버 운영체제 증적: 확인 불가 (로컬 서버 여부 미확인)" "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
    exit 0
}

diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants legacy others locked policy_error
    local evidence_id="${5:-${ITEM_ID//-/}}"
    local policy_input="$policy_file" policy_available=1
    local field="ACCOUNT" anchor="SYS" label="계정" allow_empty=0
    if [[ "$ITEM_ID" == D-04 ]]; then
        field="GRANT"
        anchor="SYS|BUILTIN"
        label="권한 부여"
    elif [[ "$ITEM_ID" == D-11 ]]; then
        anchor=""
        label="시스템 테이블 접근 주체"
    elif [[ "$ITEM_ID" == D-17 ]]; then
        anchor=""
        label="감사 저장소 접근 주체"
    elif [[ "$ITEM_ID" == D-20 ]]; then
        anchor=""
        label="객체 소유자"
    elif [[ "$ITEM_ID" == D-21 ]]; then
        anchor=""
        label="객체 권한 재부여 주체"
        allow_empty=1
        if [[ -z "$policy_file" && "${4:-0}" == 1 ]]; then
            policy_input=/dev/null
            policy_available=0
        fi
    fi
    local display_only=0
    if (( policy_available )) && [[ ! -f "$policy_input" || ! -r "$policy_input" ]]; then
        policy_input=/dev/null
        policy_available=0
        display_only=1
    fi
    anchor="${3-$anchor}"
    local result="MANUAL" status="수동진단" evidence="- ${label} 대조: 확인 불가"
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]]; then
        if (( policy_available )); then dbms_submission "$policy_input"; fi
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" CIIP_PREFIX="CIIP:${evidence_id}:" CIIP_FIELD="$field" \
            CIIP_EMPTY="$allow_empty" CIIP_POLICY="$policy_available" CIIP_BOM=$'\xef\xbb\xbf' awk '
            BEGIN {
                prefix=ENVIRON["CIIP_PREFIX"]; field=ENVIRON["CIIP_FIELD"]
                allow_empty=ENVIRON["CIIP_EMPTY"]+0; policy_available=ENVIRON["CIIP_POLICY"]+0
                bom=ENVIRON["CIIP_BOM"]
                anchor=ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"]
                needs_approval=(prefix ~ /^CIIP:(D02|D04|D17|D20):/)
                exempt_admin=(prefix ~ /^CIIP:(D17|D20):/)
            }
            function invalid_value(value) {
                return value == "" || value ~ /[[:cntrl:]]/ ||
                    (field == "GRANT" && value !~ /^[^|]+\|(BUILTIN|(SYSTEM|ROLE):[^|]+)$/)
            }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            { sub(/\r$/, "") }
            # D-21의 승인 목록은 직접 부여 여부를 판단하는 증적이 아니다.
            FILENAME == ARGV[1] && prefix == "CIIP:D21:" && (invalid_value($0) || index($0, bom)) {
                policy_error=1
                policy_available=0
                next
            }
            index($0, bom) { invalid=1 }
            FILENAME == ARGV[1] {
                if (invalid_value($0) || (needs_approval && $0 !~ /[^[:space:]]/)) invalid=1
                policy_rows++
                approved["account:" $0]=1
                next
            }
            {
                sub(/^[[:blank:]]+/, "")
                sub(/[[:blank:]]+$/, "")
                if ($0 ~ /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/) invalid=1
                if ($0 == substr(prefix, 1, length(prefix)-1)) invalid=1
                if (index($0, prefix) != 1) next
                $0=substr($0, length(prefix)+1)
            }
            /^COUNT:/ {
                count_seen++
                if ($0 !~ /^COUNT:(0|[1-9][0-9]*):END$/ ||
                    ($0 == "COUNT:0:END" && !allow_empty)) invalid=1
                sub(/^COUNT:/, "")
                sub(/:END$/, "")
                inventory_size=$0+0
                next
            }
            index($0, field ":") == 1 {
                if ($0 !~ /:END$/) { invalid=1; next }
                $0=substr($0, length(field)+2)
                sub(/:END$/, "")
                key="account:" $0
                if (invalid_value($0) || key in seen) invalid=1
                seen[key]=1
                observed++
                names[observed]=$0
                if (prefix == "CIIP:D21:" && $0 == "PUBLIC") {
                    public_grants++
                    if (policy_available && !(key in approved)) excess++
                } else if (exempt_admin && ($0 == "SYS" || $0 == "SYSTEM" || (prefix == "CIIP:D20:" && $0 == "PUBLIC") ||
                    (prefix == "CIIP:D17:" && $0 == "AUDSYS"))) {
                    excluded[observed]=1; administrators++
                    next
                } else if (prefix == "CIIP:D02:") {
                    next
                } else if ((policy_available && !(key in approved)) || (anchor == "" && $0 == "PUBLIC")) {
                    excess++
                }
                next
            }
            # 관리자가 잠근 계정. 이 행이 없는 이전 제출 자료에서는 잠긴 것으로 보지 않는다.
            /^LOCKED:.+:END$/ && prefix == "CIIP:D02:" {
                sub(/^LOCKED:/, "")
                sub(/:END$/, "")
                if (("account:" $0) in locked) invalid=1
                locked["account:" $0]=1
                next
            }
            /^LEGACY:END$/ { legacy=1; next }
            { invalid=1 }
            END {
                for (key in locked) if (!(key in seen)) invalid=1
                if (invalid || count_seen != 1 || inventory_size != observed) exit 1
                if (policy_error && (!observed || (legacy && !public_grants))) exit 1
                if (needs_approval && policy_available && !policy_rows) exit 1
                # D-02는 잠긴 계정 행까지 모두 읽은 뒤에 센다.
                if (prefix == "CIIP:D02:" && policy_available) for (i=1; i<=observed; i++) {
                    if (("account:" names[i]) in approved) continue
                    if (("account:" names[i]) in locked) closed++
                    else excess++
                }
                required_count=split(anchor, required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in seen)) exit 1
                }
                print observed+0, excess+0, public_grants+0, legacy+0, observed-administrators, closed+0, policy_error+0
                for (i=1; i<=observed; i++) {
                    state=(("account:" names[i]) in approved ? "승인" : "미승인")
                    if (excluded[i]) state="대조 제외"
                    if (!policy_available) state="승인 미확인"
                    if (("account:" names[i]) in locked) {
                        if (state=="미승인") print "- 승인 목록에 없지만 잠긴 계정: " names[i]
                        else print "- " state ": " names[i] " (잠김)"
                    } else if (prefix=="CIIP:D02:" && state=="미승인") print "- 승인 목록에 없는 계정: " names[i]
                    else print "- " state ": " names[i]
                }
            }
        ' /dev/fd/3 /dev/fd/4 3< "$policy_input" 4< "$evidence_file")"; then
            read -r observed excess public_grants legacy others locked policy_error <<< "$counts"
            evidence="- 확인한 ${label}: ${observed}건"
            if [[ "$ITEM_ID" == D-02 ]]; then
                if (( policy_available )); then
                    evidence+=$'\n'"- 로그인 가능한 미승인 계정: ${excess}건"
                    evidence+=$'\n'"- 미승인이지만 로그인할 수 없는 계정: ${locked}건"
                else
                    evidence+=$'\n'"- 승인 목록: 확인 불가"
                fi
            else
                if (( policy_available )); then evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"; fi
            fi
            # D-21: 직접 부여는 승인 목록에 있어도 취약 (ROLE 경유는 조회에서 제외).
            if (( display_only && observed && others == 0 )); then
                # SYS and SYSTEM are the administrators the guide names, and AUDSYS only holds the audit tables.
                result="GOOD"
                status="양호"
                summary="확인한 ${label} ${observed}건이 모두 Oracle 기본 관리자 계정입니다."
            elif (( display_only )); then
                evidence+=$'\n- 기관 승인 목록: 미제공'
            elif [[ "$ITEM_ID" == D-21 ]] && (( observed && (public_grants || !legacy) )); then
                result="VULNERABLE"
                status="취약"
                evidence="- 확인한 ${label}: ${observed}건"
                if (( public_grants )); then evidence+=$'\n'"- PUBLIC 재부여 권한: ${public_grants}건"; fi
                if [[ "$policy_error" == 1 ]]; then
                    evidence+=$'\n- 승인 목록: 형식 오류 (승인 여부 미확인)'
                elif (( policy_available )); then
                    evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="ROLE이 아닌 직접 WITH GRANT OPTION 부여를 확인했습니다. 승인 목록 등재 여부와 관계없이 취약입니다."
            elif [[ "$ITEM_ID" == D-21 ]] && (( ! policy_available && observed )); then
                evidence="- 확인한 ${label}: ${observed}건"$'\n'"- 기관 승인 목록: 미제공"
            elif [[ "$ITEM_ID" == D-21 ]] && (( observed && legacy )); then
                summary="이 Oracle 버전은 내장 계정 표시(ORACLE_MAINTAINED)가 없습니다. 직접 부여 계정이 내장 계정인지 확인하세요. 일반 사용자라면 승인 여부와 관계없이 취약입니다."
            elif [[ "$ITEM_ID" == D-02 ]] && (( legacy )); then
                summary="이 Oracle 버전은 내장 계정 표시(ORACLE_MAINTAINED)가 없습니다. 영구 잠금 계정을 포함한 조회 계정이 내장 계정인지와 필요성을 확인하세요."
            elif (( public_grants )); then
                result="VULNERABLE"
                status="취약"
                evidence="- 확인한 ${label}: ${observed}건"$'\n'"- PUBLIC 재부여 권한: ${public_grants}건"
                if (( policy_available )); then
                    evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="카탈로그 조회 결과에서 PUBLIC의 객체 권한 재부여를 확인했습니다."
            elif (( excess && legacy )); then
                summary="이 Oracle 버전은 내장 계정 표시(ORACLE_MAINTAINED)가 없습니다. 승인 목록에 없는 ${label}가 내장 계정인지 확인하세요."
            elif (( excess )); then
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            else
                result="GOOD"
                status="양호"
                if (( locked )); then
                    summary="승인 목록에 없는 계정은 모두 잠겨 있어 로그인할 수 없습니다."
                elif (( observed )); then
                    summary="조회한 ${label} 기록이 모두 승인 목록에 포함됩니다."
                else
                    summary="전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다."
                fi
            fi
            if [[ "$counts" == *$'\n'* ]]; then
                local line display
                while IFS= read -r line; do
                    ciip_display_name display "$line"
                    evidence+=$'\n'"$display"
                done <<< "${counts#*$'\n'}"
            fi
        elif (( ! display_only )); then
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

oracle_unverified_path() {
    local display
    ciip_display_name display "${2:-경로 미수신}"
    path_details+=$'\n'"- $1: $display (확인 불가)"
}

check_path_mode() {
    local path="$1" metadata mode owner prior key display octal index=0
    key="$(command_exec realpath "$path" 2>/dev/null)" || key="$path"
    for prior in ${checked_paths[@]+"${checked_paths[@]}"}; do
        if [[ "$prior" == "$key" ]]; then
            # A catalog file may already have been checked under the installation home.
            if [[ "${2:-}" == catalog && "${path_state[index]:-}" == verified ]]; then
                path_state[index]=counted
                catalog_checked=$((catalog_checked + 1))
            fi
            return 0
        fi
        index=$((index + 1))
    done
    checked_paths+=("$key")
    ciip_display_name display "$path"
    if ! metadata="$(command_exec stat -Lc '%a %u' -- "$path" 2>/dev/null ||
                     command_exec stat -Lf '%Op %u' "$path" 2>/dev/null)" ||
       [[ ! "$metadata" =~ ^([0-7]{1,6})[[:blank:]]([0-9]+)$ ]]; then
        path_details+=$'\n'"- 경로 $display: 권한·소유자 확인 불가"
        uncertain=$((uncertain + 1))
        return
    fi
    mode=$((8#${BASH_REMATCH[1]} & 07777))
    owner="${BASH_REMATCH[2]}"
    printf -v octal '%04o' "$mode"
    path_details+=$'\n'"- 경로 $display: $octal (UID $owner)"
    checked=$((checked + 1))
    if [[ "${2:-}" == catalog ]]; then
        path_state[index]=counted
        catalog_checked=$((catalog_checked + 1))
    else
        path_state[index]=verified
    fi
    # Directory entries require both write and search access to modify.
    if { [[ -d "$path" ]] && (( (mode & 01003) == 0003 )); } ||
       { [[ ! -d "$path" ]] && (( mode & 0002 )); }; then
        writable=$((writable + 1))
    elif (( mode & 0022 )) || [[ "$owner" != 0 && "$owner" != "$oracle_owner" ]]; then
        uncertain=$((uncertain + 1))
    fi
}

check_path() {
    local path="$1" resolved parent display
    if [[ "$path" != /* || "$path" =~ [[:cntrl:]] ]] ||
       ! resolved="$(command_exec realpath "$path" 2>/dev/null)" || [[ ! -e "$resolved" ]]; then
        ciip_display_name display "$path"
        path_details+=$'\n'"- 경로 $display: 실제 경로 확인 불가"
        uncertain=$((uncertain + 1))
        return
    fi
    check_path_mode "$resolved" "${2:-}"
    for parent in "${path%/*}" "${resolved%/*}"; do
        while [[ -n "$parent" ]]; do
            check_path_mode "$parent"
            parent="${parent%/*}"
        done
    done
}

# Use one DBA session to determine which catalog evidence is already available.
oracle_probe_sql() {
    local control
    for control in "${oracle_probe_items[@]}"; do
        oracle_catalog_item "$control" || continue
        if [[ "$control" == D-14 ]] && ! oracle_is_local_host; then continue; fi
        oracle_export_sql "$control" | sed 's/^WHENEVER SQLERROR EXIT FAILURE$/WHENEVER SQLERROR CONTINUE/'
    done
}

dbms_auto_catalog() {
    local directory="$1" control field var file
    shift
    [[ -n "${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}" && -n "${DBMS_PASSWORD:-${ORACLE_PASSWORD:-}}" ]] || return 0
    command -v sqlplus >/dev/null 2>&1 || return 0
    local -a oracle_probe_items=("$@")
    local oracle_batch_dir="$directory/oracle-report"
    mkdir -p "$oracle_batch_dir" || oracle_batch_dir=""
    export CIIP_ORACLE_REPORT_DIR="$oracle_batch_dir"
    if ! ciip_run_item run_oracle_live_sql oracle_probe_sql > "$directory/native-export"; then return 0; fi
    for control in "${oracle_probe_items[@]}"; do
        oracle_catalog_item "$control" || continue
        field="CATALOG_${control//-/}"; var="CIIP_ORACLE_$field"
        [[ -z "${!var:-}" ]] || continue
        file="$directory/native-$field"
        LC_ALL=C CIIP_START="CIIP:FIELD:$field:END" CIIP_FINISH="CIIP:COMPLETE:${control//-/}:END" awk '
            BEGIN { start=ENVIRON["CIIP_START"]; finish=ENVIRON["CIIP_FINISH"] }
            /^CIIP:TARGET:/ { header=$0; active=0; next }
            $0 == start { print header; active=1 }
            active { print }
            $0 == finish { active=0 }
        ' "$directory/native-export" > "$file"
        if oracle_read_evidence "$field" "$file" validate; then
            printf -v "$var" '%s' "$file"
            export "$var"
        fi
    done
    export CIIP_ORACLE_NATIVE_DIRECTORY="$directory"
}

# 공동 조회는 개별 명령 기록보다 먼저 끝난다. 성공한 같은 항목의 원본만 인정한다.
oracle_reference_batch_ready() {
    local dir="${CIIP_ORACLE_NATIVE_DIRECTORY:-}" code="${ITEM_ID//-/}" var="CIIP_ORACLE_CATALOG_${ITEM_ID//-/}"
    [[ -n "$dir" && "$CIIP_ORACLE_REPORT_DIR" == "$dir/oracle-report" &&
       "$oracle_batch_code" == "$code" && "${!var:-}" == "$dir/native-CATALOG_$code" &&
       -f "${!var}" && ! -L "${!var}" ]] || return 1
    # SQLERROR CONTINUE이면 오류가 있어도 SQL*Plus가 0으로 끝날 수 있다.
    LC_ALL=C awk '/^[[:space:]]*(ORA-|SP2-|TNS-)/ {exit 1}' "$dir/native-export" || return 1
    oracle_read_evidence "CATALOG_$code" "${!var}" rows >/dev/null
}

oracle_reference_sql() {
    printf '%s\n' 'SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767 TRIMSPOOL ON' "$ref_sql;"
}

oracle_reference_submitted() {
    local var="CIIP_ORACLE_CATALOG_${ITEM_ID//-/}"
    [[ -z "${CIIP_ORACLE_SUBMITTED_CATALOG:-}" ]] || return 0
    # 단독 실행에서 방금 검증한 정책 재확인 표식은 DBA 제출 파일이 아니다.
    [[ "${oracle_verified_probe:-}" == "$var" && "${!var:-}" == native-query-available ]] && return 1
    [[ -n "${!var:-}" && "${!var}" != "${CIIP_ORACLE_NATIVE_DIRECTORY:-}/native-CATALOG_${ITEM_ID//-/}" ]]
}

dbms_reference_fetch() {
    local ref_sql="$1"
    ! oracle_reference_submitted && run_oracle_live_sql oracle_reference_sql
}

oracle_reference_limits() {
    dbms_reference_rows "프로파일별 $1 / $2 / 계정 수" "WITH limits AS (
        SELECT profile, MAX(CASE WHEN resource_name='$1' THEN limit END) a,
               MAX(CASE WHEN resource_name='$2' THEN limit END) b
        FROM sys.dba_profiles WHERE resource_type='PASSWORD' GROUP BY profile
    ), effective AS (
        SELECT u.profile, CASE WHEN p.a='DEFAULT' THEN d.a ELSE p.a END a,
               CASE WHEN p.b='DEFAULT' THEN d.b ELSE p.b END b
        FROM sys.dba_users u LEFT JOIN limits p ON u.profile=p.profile
        LEFT JOIN limits d ON d.profile='DEFAULT'
        WHERE u.authentication_type <> 'NONE' AND (u.account_status NOT LIKE '%LOCKED%' OR u.account_status LIKE '%LOCKED(TIMED)%')
    ) SELECT 'CIIP:REF:'||profile||' / '||NVL(a,'확인 불가')||' / '||NVL(b,'확인 불가')||' / '||COUNT(*)
      FROM effective GROUP BY profile,a,b ORDER BY profile"
}

dbms_report_reference() {
    local ref_dir ref_network ref_versions ref_approved ref_days="${CIIP_ORACLE_INACTIVE_DAYS:-}"
    case "$1" in
        D-01)
            dbms_reference_rows "기본 계정 / 상태 / 잠금일" "SELECT 'CIIP:REF:'||username||' / '||account_status||' / '||NVL(TO_CHAR(lock_date,'YYYY-MM-DD'),'없음')
                FROM sys.dba_users WHERE username IN ('SYS','SYSTEM','SCOTT','HR','OE','PM','SH','IX','OUTLN','DBSNMP','XDB','MDSYS','ORDSYS','WMSYS','CTXSYS','EXFSYS','APPQOSSYS','SYSMAN','ANONYMOUS') OR username IN (SELECT username FROM sys.dba_users_with_defpwd) ORDER BY username" ;;
        D-02)
            dbms_reference_rows "계정 / 프로파일 / 상태 / 만료일" "SELECT 'CIIP:REF:'||username||' / '||profile||' / '||account_status||' / '||NVL(TO_CHAR(expiry_date,'YYYY-MM-DD'),'없음') FROM sys.dba_users ORDER BY username"
            dbms_reference_rows "OPEN 로그인 기록 없음 / 생성일" "SELECT 'CIIP:REF:'||username||' / '||TO_CHAR(created,'YYYY-MM-DD') FROM sys.dba_users WHERE account_status='OPEN' AND last_login IS NULL ORDER BY username"
            if [[ "$ref_days" =~ ^[1-9][0-9]{0,5}$ ]]; then
                dbms_reference_rows "기관 기준 ${ref_days}일 초과 / 마지막 로그인 / 경과일" "SELECT 'CIIP:REF:'||username||' / '||TO_CHAR(last_login,'YYYY-MM-DD HH24:MI:SS TZH:TZM')||' / '||TRUNC(SYSDATE-CAST(last_login AS DATE)) FROM sys.dba_users WHERE last_login < SYSTIMESTAMP - NUMTODSINTERVAL($ref_days,'DAY') ORDER BY last_login"
            fi ;;
        D-03)
            if [[ "${CIIP_ORACLE_PASSWORD_GRACE_DAYS:-}" =~ ^[0-9]{1,6}$ ]]; then
                dbms_reference_rows "프로파일 / 계정 / PASSWORD_GRACE_TIME" "SELECT 'CIIP:REF:'||u.profile||' / '||u.username||' / '||CASE WHEN p.limit='DEFAULT' THEN d.limit ELSE p.limit END FROM sys.dba_users u JOIN sys.dba_profiles p ON p.profile=u.profile AND p.resource_name='PASSWORD_GRACE_TIME' LEFT JOIN sys.dba_profiles d ON d.profile='DEFAULT' AND d.resource_name=p.resource_name ORDER BY u.profile,u.username"
            fi
            if [[ "${policy_ready:-}" == 1 && "${max_days:-}" =~ ^[1-9][0-9]{0,5}$ ]] &&
                ref_approved=$(LC_ALL=C awk '{sub(/\r$/,""); if ($0 !~ /^[a-zA-Z0-9_$#.]+$/) bad=1; printf "%s%c%s%c",NR==1?"":",",39,$0,39} END {exit (bad || !NR || NR>1000)}' "$functions"); then
                dbms_reference_rows "기간·함수 예외 프로파일 / 계정 / 상태 / 잠금일 / 만료일 / 생성일 / 인증 / 검증 형식" "WITH limits AS (
                  SELECT profile, MAX(CASE WHEN resource_name='PASSWORD_LIFE_TIME' THEN limit END) days_limit,
                    MAX(CASE WHEN resource_name='PASSWORD_VERIFY_FUNCTION' THEN limit END) vf
                  FROM sys.dba_profiles WHERE resource_type='PASSWORD' GROUP BY profile
                ), settings AS (
                  SELECT u.username,u.profile,u.account_status,u.lock_date,u.expiry_date,u.created,u.authentication_type,u.password_versions,
                   CASE WHEN p.days_limit='DEFAULT' THEN d.days_limit ELSE p.days_limit END days_limit,
                   CASE WHEN p.vf='DEFAULT' THEN d.vf ELSE p.vf END vf
                  FROM sys.dba_users u JOIN limits p ON u.profile=p.profile LEFT JOIN limits d ON d.profile='DEFAULT'
                  WHERE u.authentication_type='PASSWORD' AND (u.account_status NOT LIKE '%LOCKED%' OR u.account_status LIKE '%LOCKED(TIMED)%')
                ) SELECT 'CIIP:REF:'||profile||' / '||username||' / '||account_status||' / '||NVL(TO_CHAR(lock_date,'YYYY-MM-DD'),'없음')||' / '||NVL(TO_CHAR(expiry_date,'YYYY-MM-DD'),'없음')||' / '||TO_CHAR(created,'YYYY-MM-DD')||' / '||authentication_type||' / '||password_versions
                FROM settings WHERE days_limit='UNLIMITED' OR CASE WHEN REGEXP_LIKE(days_limit,'^[0-9]+([.,][0-9]+)?$') THEN TO_NUMBER(days_limit) END > $max_days OR NVL(vf,'NULL') NOT IN ($ref_approved) ORDER BY profile,username"
            else
                printf '%s\n' '- 참고 기간·함수 예외: 확인 불가 (기관 기준 또는 승인 자료 미확인)'
            fi ;;
        D-05) oracle_reference_limits PASSWORD_REUSE_MAX PASSWORD_REUSE_TIME ;;
        D-09) oracle_reference_limits FAILED_LOGIN_ATTEMPTS PASSWORD_LOCK_TIME ;;
        D-08)
            ref_dir="${TNS_ADMIN:-${ORACLE_HOME:+$ORACLE_HOME/network/admin}}"
            ref_network="$ref_dir/sqlnet.ora"
            if [[ "$ref_dir" != /* ]] || ! oracle_is_local_host; then ref_versions="확인 불가 (서버 경로 미확인)"
            elif [[ ! -e "$ref_network" && -x "$ref_dir" ]]; then ref_versions="파일 없음"
            elif [[ ! -f "$ref_network" || ! -r "$ref_network" ]] ||
                ! ref_versions=$(command_exec LC_ALL=C awk -F= '
                toupper($1) ~ /^[[:space:]]*SQLNET[.]ALLOWED_LOGON_VERSION_(SERVER|CLIENT)[[:space:]]*$/ {
                    sub(/#.*/,"",$2); gsub(/^[[:space:]]+|[[:space:]]+$/,"",$1); gsub(/^[[:space:]]+|[[:space:]]+$/,"",$2)
                    print toupper($1) "=" (NF==2 && $2 ~ /^[0-9]+[aA]?$/ ? $2 : "확인 불가")
                }' "$ref_network"); then ref_versions="확인 불가 (파일 조회 실패)"; fi
            local ref_version
            while IFS= read -r ref_version; do
                printf -- '- 참고 sqlnet.ora 접속 버전: %s\n' "$ref_version"
            done <<< "${ref_versions:-설정 없음}" ;;
    esac
}

oracle_note_network() {
    local dir="${TNS_ADMIN:-${ORACLE_HOME:+$ORACLE_HOME/network/admin}}" file
    if [[ "$dir" != /* ]] || ! oracle_is_local_host; then
        printf -- '- 참고 %s: 확인 불가 (서버 경로 미확인)\n' "$2"
        return 0
    fi
    file="$dir/$2"
    if [[ "$1" == D-15 ]]; then
        dbms_note_metadata "$file" 'listener.ora 권한·소유·크기·수정 시각'
        return 0
    fi
    if [[ "$1" == D-12 ]]; then
        dbms_note_config "$file" "$2" listener
    else
        dbms_note_config "$file" "$2" oracle
    fi
}

# 전체 설정과 동일한 스냅샷에서 키별 위치만 안내한다.
oracle_listener_keys() {
    local key rows
    for key in PASSWORDS ADMIN_RESTRICTIONS; do
        if rows=$(LC_ALL=C awk -v key="$key" '
            {
                number=$1
                sub(/:$/, "", number)
                sub(/^[0-9]+: /, "")
                if (toupper($0) ~ ("^[[:space:]]*" key "_[[:alnum:]_.-]+[[:space:]]*=")) {
                    sub(/[[:space:]]*=.*/, "")
                    print $0 " (listener.ora " number "행)"
                }
            }' <<< "$1"); then
            dbms_note_lines "리스너 $key 설정" "$rows"
        else
            printf -- '- 참고 리스너 %s 설정: 확인 불가\n' "$key"
        fi
    done
}

dbms_extra_notes() {
    local home
    case "$1" in
        D-01)
            dbms_reference_rows '기본·예제 계정 / 인증 / PASSWORD_VERSIONS' "SELECT 'CIIP:REF:'||username||' / '||authentication_type||' / '||NVL(password_versions,'NULL') FROM sys.dba_users WHERE username IN ('SYS','SYSTEM','DBSNMP','SYSMAN','OUTLN','SCOTT','HR','OE','PM','SH','IX','BI','EXFSYS','XDB','MDSYS','ORDSYS','WMSYS','CTXSYS','APPQOSSYS','ANONYMOUS') OR username IN (SELECT username FROM sys.dba_users_with_defpwd) ORDER BY username"
            dbms_reference_rows '기본 계정 / 프로파일 / PASSWORD 제한' "SELECT 'CIIP:REF:'||u.username||' / '||p.profile||' / '||p.resource_name||'='||p.limit FROM sys.dba_users u JOIN sys.dba_profiles p ON p.profile=u.profile WHERE p.resource_type='PASSWORD' AND u.username IN ('SYS','SYSTEM','DBSNMP','SYSMAN','OUTLN') ORDER BY u.username,p.resource_name" ;;
        D-02) dbms_reference_rows '내장 계정 (ORACLE_MAINTAINED=Y)' "SELECT 'CIIP:REF:'||username FROM sys.dba_users WHERE oracle_maintained='Y' ORDER BY username" ;;
        D-03) dbms_reference_rows '전체 계정 / 상태 / 프로파일 / 비밀번호 제한' "SELECT 'CIIP:REF:'||u.username||' / '||u.account_status||' / '||u.profile||' / '||LISTAGG(p.resource_name||'='||CASE WHEN p.limit='DEFAULT' THEN d.limit||'(DEFAULT)' ELSE p.limit END,', ') WITHIN GROUP (ORDER BY p.resource_name)
                FROM sys.dba_users u JOIN sys.dba_profiles p ON p.profile=u.profile AND p.resource_type='PASSWORD'
                LEFT JOIN sys.dba_profiles d ON d.profile='DEFAULT' AND d.resource_name=p.resource_name
                GROUP BY u.username,u.account_status,u.profile ORDER BY u.username" ;;
        D-04) dbms_reference_rows '수여 대상 / 역할 / ADMIN_OPTION' "SELECT 'CIIP:REF:'||grantee||' / '||granted_role||' / '||admin_option FROM sys.dba_role_privs ORDER BY grantee,granted_role" ;;
        D-05) dbms_reference_rows '프로파일 / 자원 종류 / 제한' "SELECT 'CIIP:REF:'||profile||' / '||resource_type||' / '||resource_name||'='||limit FROM sys.dba_profiles ORDER BY profile,resource_type,resource_name" ;;
        D-06) dbms_reference_rows '계정 / 상태 / 잠금 / 만료 / 생성 / 프로파일' "SELECT 'CIIP:REF:'||username||' / '||account_status||' / '||NVL(TO_CHAR(lock_date,'YYYY-MM-DD'),'NULL')||' / '||NVL(TO_CHAR(expiry_date,'YYYY-MM-DD'),'NULL')||' / '||TO_CHAR(created,'YYYY-MM-DD')||' / '||profile FROM sys.dba_users ORDER BY username" ;;
        D-07)
            ciip_display_name home "${ORACLE_HOME:-미지정}"
            printf -- '- 참고 점검 호스트 ORACLE_HOME: %s\n' "$home"
            dbms_note_processes ora
            dbms_note_os_accounts
            dbms_note_environment ora
            dbms_note_host network ;;
        D-08) dbms_reference_rows '전체 계정 / 상태 / PASSWORD_VERSIONS' "SELECT 'CIIP:REF:'||username||' / '||account_status||' / '||NVL(password_versions,'NULL') FROM sys.dba_users ORDER BY username" ;;
        D-10) oracle_note_network "$1" sqlnet.ora ;;
        D-14)
            if [[ "${ORACLE_HOME:-}" == /* ]] && oracle_is_local_host; then
                home="${ORACLE_HOME%/}/bin"
                dbms_note_paths "$2" "$home/sqlplus" "$home/sqlldr" "$home/sqlload" "$home/proc" "$home/oraenv" "$home/oerr" \
                    "$home/exp" "$home/imp" "$home/tkprof" "$home/tnsping" "$home/wrap"
            fi ;;
        D-12|D-15)
            oracle_note_network "$1" listener.ora
            if [[ "$1" == D-12 ]]; then printf '%s\n' '- 참고 구성 제품 버전: D-25의 PRODUCT_COMPONENT_VERSION 참조 (리스너 점검에서 DB 접속 생략)'; fi ;;
        D-17) dbms_reference_rows '감사 테이블 / 소유자' "SELECT 'CIIP:REF:'||table_name||' / '||owner FROM sys.dba_tables WHERE table_name='AUD\$' ORDER BY owner" ;;
        D-19) dbms_reference_rows '인스턴스 / OS 인증 설정' "SELECT 'CIIP:REF:'||inst_id||' / '||name||'='||value FROM sys.gv_\$system_parameter WHERE name IN ('os_roles','remote_os_roles','remote_os_authent') ORDER BY inst_id,name" ;;
        D-21) dbms_reference_rows '재부여 가능 GRANTEE / OWNER / TABLE_NAME / PRIVILEGE' "SELECT 'CIIP:REF:'||grantee||' / '||owner||' / '||table_name||' / '||privilege FROM sys.dba_tab_privs WHERE grantable='YES' ORDER BY grantee,owner,table_name" ;;
        D-25) dbms_reference_rows 'PRODUCT_COMPONENT_VERSION 제품 / 버전 / 상태' "SELECT 'CIIP:REF:'||product||' / '||version||' / '||status FROM product_component_version ORDER BY product" ;;
        D-26)
            if [[ "$2" != *"- audit_trail:"* ]]; then
                dbms_reference_rows 'audit_trail' "SELECT 'CIIP:REF:'||value FROM sys.v_\$parameter WHERE name='audit_trail'"
            fi ;;
    esac
    return 0
}
