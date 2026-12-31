#!/bin/bash
DBMS_PRODUCT=POSTGRES
source "$SCRIPT_DIR/lib/catalog_review.sh" || return 1
[[ "${1:-}" == --print-evidence-sql ]] || ! type command_log_start >/dev/null 2>&1 || command_log_start
CIIP_PG_GIVEN_TARGET="${DB_HOST:-}${DB_PORT:-}${PGHOST:-}${PGPORT:-}"
pg_missing_ready=""

# D-04: the guide revokes these attributes as administrator rights, like SUPERUSER.
pg_admin_role_filter="NOT r.rolsuper AND r.rolname !~ '^pg_' AND (r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
                    OR COALESCE((row_to_json(r)->>'rolbypassrls')::boolean, false) OR EXISTS (
                    SELECT 1 FROM pg_catalog.pg_roles s WHERE s.rolsuper AND pg_has_role(r.oid, s.oid, 'MEMBER')))"

pg_scope_read() {
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    PGDATABASE=postgres PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w \
        -v ON_ERROR_STOP=1 "${connection[@]}" -c "$1" </dev/null 2>/dev/null
}

dbms_unchecked_targets() {
    local rows line database="" extra=0 extra_names="" display
    # D-07 scans every server process.
    case "$1" in D-07) return 0 ;; esac
    if [[ -z "$CIIP_PG_GIVEN_TARGET" && "${DB_HOST:-localhost}" == localhost && "${DB_PORT:-5432}" == 5432 ]]; then
        rows=$(dbms_other_processes 'PostgreSQL 인스턴스' '^(postgres|postmaster)$') || return 1
        if [[ -n "$rows" ]]; then printf '%s' "$rows"; return 0; fi
    fi
    case "$1" in
        D-02|D-04|D-06|D-10|D-11|D-17|D-18|D-20|D-21) ;;
        *) return 0 ;;
    esac
    # Without a live client the submitted rows are the only source.
    if pg_has_submission; then
        case "$1" in
            D-04) printf 'DBA 제출 자료만으로는 CREATEROLE·CREATEDB·REPLICATION·BYPASSRLS 역할과 슈퍼유저 역할 구성원을 확인할 수 없습니다.' ;;
            D-17|D-20) printf 'DBA 제출 자료만으로는 다른 데이터베이스를 확인할 수 없습니다.' ;;
        esac
        return 0
    fi
    command -v psql >/dev/null 2>&1 || return 0
    case "$1" in
        D-17) [[ -n "${CIIP_POSTGRESQL_AUDIT_DB:-}" ]] || database=1 ;;
        D-20) [[ -n "${CIIP_POSTGRES_DATABASE:-}" ]] || database=1 ;;
        D-04)
            rows=$(pg_scope_read "SELECT CASE WHEN r.rolname ~ '[[:cntrl:]]' THEN 'CIIP:ADMIN_REVIEW:' ELSE 'CIIP:ADMIN:' END ||
                    regexp_replace(r.rolname, '[[:cntrl:]]', '?', 'g') FROM pg_catalog.pg_roles r
                WHERE $pg_admin_role_filter
                UNION ALL SELECT 'CIIP:ADMIN_DONE';") || return 1
            [[ $'\n'"$rows"$'\n' == *$'\nCIIP:ADMIN_DONE\n'* ]] || return 1
            dbms_used_material APPROVED_SUPERUSERS "${CIIP_POSTGRES_APPROVED_SUPERUSERS:-}"
            while IFS= read -r line; do
                [[ "$line" == CIIP:ADMIN:* || "$line" == CIIP:ADMIN_REVIEW:* ]] || continue
                # A name with control characters cannot be listed, so it is never compared.
                # The prefix keeps names such as 007 and 7 from being compared as numbers.
                [[ "$line" == CIIP:ADMIN:* ]] && PG_ROLE="${line#CIIP:ADMIN:}" LC_ALL=C awk 'NR == 1 { sub(/^\357\273\277/, "") }
                    { sub(/\r$/, "") } ("x" $0) == ("x" ENVIRON["PG_ROLE"]) { found=1 } END { exit !found }' \
                    "${CIIP_POSTGRES_APPROVED_SUPERUSERS:-/dev/null}" 2>/dev/null || {
                    extra=$((extra + 1))
                    ciip_display_name display "${line#CIIP:ADMIN*:}"
                    extra_names+=$'\n'"- 추가 승인 확인 역할: $display"
                }
            done <<< "$rows"
            if (( extra )); then
                printf '승인 목록에 없는 CREATEROLE·CREATEDB·REPLICATION·BYPASSRLS 역할 또는 슈퍼유저 역할 구성원이 %s개 있습니다.' "$extra"
                printf '%s' "$extra_names"
            fi ;;
    esac
    if [[ -n "$database" ]]; then
        rows=$(pg_scope_read "SELECT 'CIIP:OTHER_DB:' || COUNT(*) FROM pg_catalog.pg_database
            WHERE datallowconn AND NOT datistemplate AND datname <> 'postgres';") || return 1
        [[ "$rows" =~ ^CIIP:OTHER_DB:([0-9]+)$ ]] || return 1
        if (( BASH_REMATCH[1] > 0 )); then
            printf '점검하지 않은 다른 데이터베이스가 %s개 있습니다.' "${BASH_REMATCH[1]}"
        fi
    fi
}

catalog_endpoint() {
    local host="${DB_HOST:-${PGHOST:-localhost}}" database="${CIIP_POSTGRES_DATABASE:-postgres}"
    local audit="${CIIP_POSTGRESQL_AUDIT_DB:-postgres}" logging="${CIIP_POSTGRESQL_AUDIT_DATABASE:-postgres}"
    local part
    printf '%s:%s' "$host" "${DB_PORT:-5432}"
    for part in "$database" "$audit" "$logging"; do
        part=${part//%/%25}
        printf '/%s' "${part//\//%2F}"
    done
    if [[ -n "${CIIP_POSTGRESQL_SYSTEM_IDENTIFIER:-}" ]]; then
        [[ "$CIIP_POSTGRESQL_SYSTEM_IDENTIFIER" =~ ^[0-9]{1,20}$ ]] || return 1
        printf '/cluster-%s' "$CIIP_POSTGRESQL_SYSTEM_IDENTIFIER"
    fi
}
dbms_input_var() {
    case "$1" in
        APPROVED_*) printf 'CIIP_POSTGRES_%s' "$1" ;;
        *) printf 'CIIP_POSTGRESQL_%s' "$1" ;;
    esac
}

pg_approval_fields() {
    case "$1" in
        D-02) echo APPROVED_ROLES ;;
        D-03) echo PASSWORD_MAX_DAYS ;;
        D-04) echo APPROVED_SUPERUSERS ;;
        D-06) echo ACCOUNT_USAGE_EVIDENCE ;;
        D-17) echo AUDIT_TABLES ;;
        D-20) echo APPROVED_OBJECT_OWNERS ;;
        D-26) echo REQUIRED_LOG_STATEMENT ;;
    esac
}

catalog_field_guide() {
    case "$1" in
        ACCOUNT_USAGE_EVIDENCE) echo '계정 이름과 사용 구분(INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN)을 탭으로 구분' ;;
        AUDIT_TABLES) echo '검토할 감사 테이블을 schema.table 형식의 쉼표 구분 목록 한 줄로 입력' ;;
        APPROVED_OBJECT_OWNERS) echo 'DB 관리자 또는 응용 프로그램 관리자로 승인한 PostgreSQL 역할 이름만 한 줄에 하나씩 입력' ;;
        PASSWORD_MAX_DAYS) echo '기관 정책에서 승인한 최대 사용 일수 숫자 한 줄' ;;
        REQUIRED_LOG_STATEMENT) echo '기관이 승인한 log_statement 값을 한 줄로 입력' ;;
        *) echo '기관이 승인한 PostgreSQL 역할 이름을 한 줄에 하나씩 입력' ;;
    esac
}
source "$SCRIPT_DIR/lib/postgresql_catalog.sh" || return 1
if [[ "${1:-}" == --print-evidence-sql && "${BASH_SOURCE[1]##*/}" =~ ^D([0-9]{2})_check\.sh$ ]]; then
    if ! pg_catalog_item "D-${BASH_REMATCH[1]}"; then
        printf '%s\n' '-- 이 항목은 PostgreSQL 카탈로그 SQL을 사용하지 않습니다.'
        exit 0
    fi
fi
dbms_target || return 1
if [[ "${BASH_SOURCE[1]##*/}" == D26_check.sh ]]; then
    CIIP_REPORT_INSTANCE="role-$(pg_hex "${DB_ADMIN_USER:-postgres}")"
fi

check_postgresql_tools() {
    if pg_has_submission; then return 0; fi
    local missing_tools=()

    if ! command -v psql &>/dev/null; then
        missing_tools+=("psql")
    fi

    if [ ${#missing_tools[@]} -gt 0 ]; then
        return 1
    fi
    return 0
}

handle_missing_tools() {
    local dbms_type="$1"
    local item_id="$2"
    local item_name="$3"
    shift 3
    # Remaining args are guideline variables

    local diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="로컬 psql을 찾지 못했습니다. bash ${item_id//-/}_check.sh --print-evidence-sql로 조회문을 출력하고, 같은 대상의 DBA 조회 결과를 증적 요청에 입력하세요."
    local command_result="- psql: 명령 없음"
    local command_executed=""
    command_none "psql 명령 없음"

    # Pass through guideline variables
    pg_save_catalog_result "${item_id}" "${item_name}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" "$@"
    verify_result_saved "${item_id}"
    return 0
}

init_postgresql_vars() {
    DB_ADMIN_USER="${DB_ADMIN_USER:-postgres}"
    DB_ADMIN_PASS="${DB_ADMIN_PASS:-}"
    DB_HOST="${DB_HOST:-localhost}"
    DB_PORT="${DB_PORT:-5432}"
    export DB_ADMIN_USER DB_ADMIN_PASS DB_HOST DB_PORT
}

prompt_postgresql_connection() {
    init_postgresql_vars
    if pg_has_submission; then return 0; fi

    if [[ -n "${CIIP_POSTGRESQL_SYSTEM_IDENTIFIER:-}" || ! -t 0 ]]; then
        PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" dbms_client_exec PGPASSWORD "" ${PGCONNECT_TIMEOUT:+"PGCONNECT_TIMEOUT=$PGCONNECT_TIMEOUT"} command psql -XAtw \
            -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres -c "SELECT 1;" </dev/null >/dev/null 2>&1
        return
    fi
    if [ -z "${DB_ADMIN_PASS}" ]; then
        echo "[INFO] PostgreSQL 조회에 사용할 연결 정보를 입력하세요. Enter를 누르면 대괄호의 값을 쓰고 비밀번호는 빈 값으로 둡니다." >&2 || :
        read -p "PostgreSQL Host [${DB_HOST}]: " input_host || CIIP_INPUT_ENDED=1
        DB_HOST="${input_host:-$DB_HOST}"

        read -p "PostgreSQL Port [${DB_PORT}]: " input_port || CIIP_INPUT_ENDED=1
        DB_PORT="${input_port:-$DB_PORT}"

        read -p "PostgreSQL Username [${DB_ADMIN_USER}]: " input_user || CIIP_INPUT_ENDED=1
        DB_ADMIN_USER="${input_user:-$DB_ADMIN_USER}"

        read -s -p "PostgreSQL Password: " input_pass || CIIP_INPUT_ENDED=1
        echo "" >&2
        DB_ADMIN_PASS="${input_pass}"
    fi

    # 3회 재시도 로직 (FR-018)
    local retry_count=0
    local max_retries=3

    while [ $retry_count -lt $max_retries ]; do
        # PostgreSQL 연결 테스트
        if PGPASSWORD="${DB_ADMIN_PASS}" dbms_client_exec PGPASSWORD "" psql -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_ADMIN_USER}" -d postgres -c "SELECT 1;" &>/dev/null; then
            echo "[INFO] PostgreSQL 연결 성공" >&2
            export DB_ADMIN_USER DB_ADMIN_PASS DB_HOST DB_PORT
            return 0
        fi

        ((retry_count++)) || true
        if [ $retry_count -lt $max_retries ]; then
            echo "[WARN] PostgreSQL 연결 실패 (${retry_count}/${max_retries}). 2초 후 재시도..." >&2
            sleep 2
        fi
    done

    return 1
}

# The serial inventory loop owns one private capture pair. Only the database
# name varies between calls. Keep large results on disk until replay.
pg_scan_read() {
    local database="$1" buffer="$2" label="$3" quoted
    shift 3
    if [[ -z "$buffer" ]]; then pg_catalog_read "$database" "$@"; return; fi
    local -a status
    command_quote "$database" quoted
    if [[ -n "${PGCONNECT_TIMEOUT:-}" ]]; then export PGCONNECT_TIMEOUT; fi
    command psql "$@" | cat > "$buffer" &&
        status=("${PIPESTATUS[@]}") || status=("${PIPESTATUS[@]}")
    if (( status[1] != 0 )); then command_log_failed; return 125; fi
    ciip_replay_output "PGPASSWORD=(비밀번호 생략) PGDATABASE=$quoted$label" "$buffer" "${status[0]}"
}

# Optional $4 is a printf format for each database's counts; $5 lists the names behind them.
# The names are shown only and never change a result.
scan_postgresql_catalogs() {
    local query="$1" pattern="$2" zero="$3" format="${4:-}" names_query="${5:-}" databases database state
    local details="" display names line
    local checked=0 findings=0 incomplete=0
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    local list_query="$(pg_database_inventory)"

    if databases="$(PGDATABASE=postgres PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -c "$list_query" </dev/null 2>/dev/null)"; then
        local buffer="" label="" arg quoted
        local -a args=(-XAt -w -v ON_ERROR_STOP=1 "${connection[@]}" -c "$query")
        if [[ -n "${CIIP_COMMAND_LOG:-}" ]] && ! pg_has_submission; then
            buffer="$CIIP_COMMAND_LOG.pg.$RANDOM$RANDOM"
            if ! (umask 077; set -C; : > "$buffer" && : > "$buffer.err"); then
                command_log_failed
                buffer=""
            fi
            if [[ -n "${PGCONNECT_TIMEOUT:-}" ]]; then
                command_quote "$PGCONNECT_TIMEOUT" quoted
                label=" PGCONNECT_TIMEOUT=$quoted"
            fi
            for arg in command psql "${args[@]}"; do
                command_quote "$arg" quoted
                label+=" $quoted"
            done
        fi
        while IFS= read -r database; do
            if [[ ! "$database" =~ ^CIIP:DB:([^[:cntrl:]]+)$ ]]; then
                incomplete=$((incomplete + 1))
                details+=$'\n- DB 목록: 확인 불가 (이름 누락 또는 형식 오류)'
                continue
            fi
            database="${BASH_REMATCH[1]}"
            if [[ -n "$format" ]]; then ciip_display_name display "$database"; fi
            # Treat catalog names as database names, never connection strings.
            if state="$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_scan_read "$database" "$buffer" "$label" \
                "${args[@]}" </dev/null 2>/dev/null)" &&
                [[ "$state" =~ $pattern ]]; then
                checked=$((checked + 1))
                if [[ -n "$format" ]]; then
                    printf -v line "$format" "${BASH_REMATCH[@]:1}"
                    details+=$'\n'"- DB $display: $line"
                fi
                if [[ "$state" != "$zero" ]]; then
                    findings=$((findings + 1))
                    if [[ -z "$names_query" ]]; then :
                    elif pg_has_submission; then details+=$'\n'"- DB $display: 대상 이름은 제출 자료에 없음"
                    elif names="$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$database" \
                        -XAt -w -v ON_ERROR_STOP=1 "${connection[@]}" -c "$names_query" </dev/null 2>/dev/null)" && [[ -n "$names" ]]; then
                        while IFS= read -r line; do
                            ciip_display_name line "$line"
                            details+=$'\n'"- DB $display: $line"
                        done <<< "$names"
                    else details+=$'\n'"- DB $display: 대상 이름을 조회하지 못함"; fi
                fi
            elif [[ -n "$format" && "$state" == CIIP:D11:REVIEW_SUPERUSER_MEMBERS:END ]]; then
                details+=$'\n'"- DB $display: 슈퍼유저 역할의 구성원 있음 (DBA 여부 확인 필요)"
                incomplete=$((incomplete + 1))
            else
                if [[ -n "$format" ]]; then details+=$'\n'"- DB $display: 확인 불가 (조회 실패 또는 결과 형식 오류)"; fi
                incomplete=$((incomplete + 1))
            fi
        done <<< "$databases"
        if [[ -n "$buffer" ]]; then rm -f -- "$buffer" "$buffer.err" || :; fi
    else
        incomplete=1
        details=$'\n- DB 목록: 확인 불가 (목록 조회 실패)'
    fi
    printf '%s %s %s\n' "$checked" "$findings" "$incomplete"
    if [[ -n "$format" ]]; then printf '%s' "${details#$'\n'}"; fi
}

check_postgresql_service() {
    if pg_has_submission; then return 0; fi
    if ! command -v pg_isready &>/dev/null; then
        pg_missing_ready=1
        echo "WARNING: pg_isready not found. Skipping service check." >&2
        return 0  # Continue, but warn
    fi

    if ! PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" dbms_client_exec PGPASSWORD "" pg_isready -h "${DB_HOST}" -p "${DB_PORT}" \
        -U "${DB_ADMIN_USER:-postgres}" -d postgres &>/dev/null; then
        return 1  # Service not running
    fi
    return 0  # Service running
}

get_postgresql_connection_info() {
    echo "psql -h ${DB_HOST} -p ${DB_PORT} -U ${DB_ADMIN_USER} -d postgres"
}

handle_dbms_not_running() {
    local dbms_type="$1"
    local item_id="$2"
    local item_name="$3"
    shift 3
    # Remaining args are guideline variables

    local diagnosis_result="MANUAL"
    local status="수동진단"
    local dbms_name=""

    dbms_name="PostgreSQL"

    local inspection_summary="${dbms_name} 서비스 응답을 확인하지 못했습니다. 대상 주소와 서비스 상태를 확인하세요."
    local command_result="- ${dbms_name} 서비스 응답: 확인 불가"
    local command_executed=""

    # Pass through guideline variables
    pg_save_catalog_result "${item_id}" "${item_name}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" "$@"
    verify_result_saved "${item_id}"
    return 0
}

handle_dbms_connection_failed() {
    local dbms_type="$1"
    local item_id="$2"
    local item_name="$3"
    shift 3
    # Remaining args are guideline variables

    local diagnosis_result="MANUAL"
    local status="수동진단"
    local dbms_name=""

    dbms_name="PostgreSQL"

    local inspection_summary="${dbms_name} 연결을 확인하지 못했습니다. 접속 정보와 조회 권한을 확인하세요."
    local command_result="- PostgreSQL 접속: 확인 불가 (연결 실패)"
    local command_executed=""

    # Pass through guideline variables
    pg_save_catalog_result "${item_id}" "${item_name}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" "$@"
    verify_result_saved "${item_id}"
    return 0
}

diagnose_postgresql_role_policy() {
    local policy_variable="$1" policy_file="$2" role_label="$3" inventory="$4"
    local database="${5:-postgres}"
    if [[ "${catalog_arguments[0]:-}" == --print-evidence-sql ]]; then
        pg_print_sql "$(pg_roles_query "$inventory")"
        if [[ "$ITEM_ID" == D-02 ]]; then pg_print_sql "$(pg_nologin_roles_query)"; fi
        return
    fi
    local allow_empty=0
    if [[ "$ITEM_ID" == D-20 ]]; then allow_empty=1; fi
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}" >&2

    # FR-022: Check required tools
    if ! check_postgresql_tools; then
        handle_missing_tools "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi


    local diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""

    # Initialize PostgreSQL connection variables
    init_postgresql_vars

    # PostgreSQL 서비스 확인
    if ! check_postgresql_service; then
        handle_dbms_not_running "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi

    # PostgreSQL 연결 시도 (FR-018)
    if ! prompt_postgresql_connection; then
        handle_dbms_connection_failed "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi

    local roles counts total excess role display role_rows="" nologin="" closed=0
    local roles_query="$(pg_roles_query "$inventory")"
    command_result="- ${role_label} 목록: 확인 불가"
    inspection_summary="${role_label} 목록을 조회할 수 없습니다."
    if [[ ! "$database" =~ [[:cntrl:]] ]] &&
        roles=$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$database" -XAt -w -v ON_ERROR_STOP=1 \
            -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_ADMIN_USER}" \
            -c "$roles_query" 2>/dev/null); then
        if [[ "$roles" == 1:* || ( -z "$roles" && "$allow_empty" == 1 ) ]]; then
            command_result="- 승인 대조용 역할 목록: 조회 완료"
            role_rows=$roles
        fi
        inspection_summary="${policy_variable}에 한 줄에 하나씩 승인된 ${role_label} 목록을 지정하세요."
        if [[ "$ITEM_ID" == D-20 ]]; then
            inspection_summary="${policy_variable}에 DB 관리자 또는 응용 프로그램 관리자로 승인된 역할만 한 줄에 하나씩 지정하세요."
        fi
        if [[ -z "$policy_file" && -z "$roles" && "$allow_empty" == 1 ]]; then
            command_result="- ${role_label}: 0개"
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="사용자 객체의 소유자가 모두 슈퍼유저 역할입니다."
        elif [[ -f "$policy_file" && -r "$policy_file" ]]; then
            dbms_submission "$policy_file"
            # 로그인할 수 없는 역할. 이 조회가 없는 이전 제출 자료에서는 모두 로그인할 수 있는 것으로 본다.
            if [[ "$ITEM_ID" == D-02 ]]; then
                nologin=$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$database" -XAt -w -v ON_ERROR_STOP=1 \
                    -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_ADMIN_USER}" \
                    -c "$(pg_nologin_roles_query)" </dev/null 2>/dev/null) || nologin=""
            fi
            if counts="$(PG_NOLOGIN="$nologin" LC_ALL=C awk -v allow_empty="$allow_empty" -v bom=$'\xef\xbb\xbf' '
                BEGIN { n=split(ENVIRON["PG_NOLOGIN"], rows, "\n"); for (i=1; i<=n; i++) if (sub(/^NOLOGIN:/, "1:", rows[i])) nologin[rows[i]]=1 }
                FILENAME == ARGV[1] {
                    if (FNR == 1 && index($0, bom) == 1) $0=substr($0, length(bom)+1)
                    sub(/\r$/, "")
                    if ($0 !~ /[^[:space:]]/ || $0 ~ /[[:cntrl:]]/ || index($0, bom)) invalid=1
                    policy_rows++
                    approved["1:" $0]=1
                    next
                }
                !NF && allow_empty { next }
                {
                    if ($0 !~ /^1:.+$/ || $0 ~ /[[:cntrl:]]/ || $0 in seen) invalid=1
                    seen[$0]=1
                    total++
                    names[total]=substr($0,3)
                    if (!($0 in approved)) { if ($0 in nologin) closed++; else excess++ }
                }
                END {
                    if (invalid || !policy_rows || (!total && !allow_empty)) exit 1
                    print total+0, excess+0, closed+0
                    for (i=1; i<=total; i++) print "1:" (("1:" names[i]) in approved ? "승인" : "미승인") (("1:" names[i]) in nologin ? "(로그인 불가)" : "") ": " names[i]
                }
            ' /dev/fd/3 - 3< "$policy_file" <<< "$roles")"; then
                read -r total excess closed <<< "$counts"
                if [[ "$ITEM_ID" == D-02 ]]; then
                    command_result="- ${role_label}: ${total}개"
                    command_result+=$'\n'"- 로그인 가능한 미승인 역할: ${excess}개"
                    command_result+=$'\n'"- 미승인이지만 로그인할 수 없는 역할: ${closed}개"
                else
                    command_result="- ${role_label}: ${total}개"$'\n'"- 승인 목록에 없는 역할: ${excess}개"
                fi
                if (( total )); then role_rows=${counts#*$'\n'}; fi
                if (( excess )); then
                    diagnosis_result="VULNERABLE"
                    status="취약"
                    inspection_summary="확인한 ${role_label} 중 일부가 승인 목록에 없습니다."
                else
                    diagnosis_result="GOOD"
                    status="양호"
                    inspection_summary="확인한 ${role_label}이 모두 승인 목록에 포함됩니다."
                    if (( closed )); then inspection_summary="승인 목록에 없는 ${role_label}은 모두 로그인할 수 없습니다."; fi
                    if [[ "$ITEM_ID" == D-20 ]]; then inspection_summary="확인한 ${role_label}이 모두 승인된 관리자 목록에 포함됩니다."; fi
                fi
            else
                inspection_summary="조회 결과와 승인 목록의 형식을 확인하고 다시 점검하세요."
            fi
        fi
    fi

    while IFS= read -r role; do
        [[ "$role" == 1:?* ]] || continue
        ciip_display_name display "${role#1:}"
        command_result+=$'\n'"- $role_label: $display"
    done <<< "$role_rows"
    if [[ "$ITEM_ID" == D-04 && -n "$role_rows" ]] && ! pg_has_submission; then
        local evidence=""
        pg_report_details "SUPERUSER가 아닌 관리 권한 역할" "SELECT regexp_replace(r.rolname, '[[:cntrl:]]', '?', 'g') || ' (' || concat_ws(', ',
                CASE WHEN r.rolcreaterole THEN 'CREATEROLE' END, CASE WHEN r.rolcreatedb THEN 'CREATEDB' END,
                CASE WHEN r.rolreplication THEN 'REPLICATION' END,
                CASE WHEN COALESCE((row_to_json(r)->>'rolbypassrls')::boolean, false) THEN 'BYPASSRLS' END,
                CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles s WHERE s.rolsuper AND pg_has_role(r.oid, s.oid, 'MEMBER'))
                     THEN 'MEMBER OF SUPERUSER' END) || ')'
                FROM pg_catalog.pg_roles r WHERE $pg_admin_role_filter ORDER BY r.rolname;"
        command_result+="$evidence"
    fi
    if [[ "$ITEM_ID" == D-20 ]]; then
        ciip_display_name display "$database"
        command_result+=$'\n'"- 대상 DB: $display"
        inspection_summary+=" 선택한 데이터베이스의 판정입니다. 다른 데이터베이스는 해당 승인 목록으로 각각 점검하세요."
    fi

    pg_save_catalog_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "${command_executed}" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    verify_result_saved "${ITEM_ID}"

    return 0
}

# Display-only queries must not reinterpret submitted catalog rows.
pg_report_details() {
    local label="$1" sql="$2" db="${3:-postgres}" rows line display
    local -a args=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then args+=(-h "$DB_HOST"); fi
    if pg_has_submission || ! rows=$(PGDATABASE="$db" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" \
        pg_catalog_read "$db" -XAt -w -v ON_ERROR_STOP=1 "${args[@]}" -c "$sql" </dev/null 2>/dev/null); then
        evidence+=$'\n'"- $label: 직접 조회하지 못해 이름을 표시할 수 없음"
    elif [[ -z "$rows" ]]; then
        evidence+=$'\n'"- $label: 없음"
    else
        while IFS= read -r line; do
            ciip_display_name display "$line"
            evidence+=$'\n'"- $label: $display"
        done <<< "$rows"
    fi
}

pg_database_inventory() {
    printf '%s\n' "SELECT 'CIIP:DB:' || CASE
        WHEN datname !~ '[[:cntrl:]]' THEN datname ELSE '' END
        FROM pg_catalog.pg_database WHERE datallowconn ORDER BY datname;"
}

# 역할 목록과 섞이지 않게 앞에 다른 표시를 붙인다.
pg_nologin_roles_query() {
    printf '%s' "SELECT 'NOLOGIN:' || rolname FROM pg_catalog.pg_roles WHERE NOT rolcanlogin AND rolname !~ '[[:cntrl:]]' ORDER BY rolname"
}

pg_roles_query() {
    local inventory="$1"
    printf '%s\n' "SELECT CASE WHEN rolname IS NULL OR rolname ~ '[[:cntrl:]]' THEN '0:'
        ELSE '1:' || rolname END FROM (${inventory}) AS inventory ORDER BY rolname;"
}

dbms_reference_fetch() {
    local ref_db
    local -a ref_args=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if pg_has_submission; then return 2; fi
    if [[ "$ITEM_ID" == D-11 ]]; then pg_note_public "$1"; return; fi
    if [[ "$ITEM_ID" != D-20 && "$ITEM_ID" != D-26 ]]; then pg_scope_read "$1"; return; fi
    ref_db=$(pg_scope_db "$ITEM_ID")
    if [[ -n "${DB_HOST:-}" ]]; then ref_args+=(-h "$DB_HOST"); fi
    PGDATABASE="$ref_db" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$ref_db" -XAt -w \
        -v ON_ERROR_STOP=1 "${ref_args[@]}" -c "$1"
}

dbms_report_reference() {
    local ref_role ref_key ref_keys=""
    case "$1" in
        D-01)
            if [[ "$2" == *"기본 관리자 계정: 확인 불가"* ]]; then
                dbms_reference_rows 'postgres 로그인 허용' "SELECT 'CIIP:REF:'||rolcanlogin::text FROM pg_catalog.pg_roles WHERE rolname='postgres'"
            fi ;;
        D-02)
            dbms_reference_rows '역할별 로그인 허용' "SELECT 'CIIP:REF:'||regexp_replace(rolname,'[[:cntrl:]]','?','g')||': '||rolcanlogin::text FROM pg_catalog.pg_roles ORDER BY rolname"
            dbms_reference_rows '로그인할 수 없는 역할의 구성원' "SELECT 'CIIP:REF:'||regexp_replace(r.rolname||': '||m.rolname,'[[:cntrl:]]','?','g')
                FROM pg_catalog.pg_auth_members a JOIN pg_catalog.pg_roles r ON r.oid=a.roleid JOIN pg_catalog.pg_roles m ON m.oid=a.member
                WHERE NOT r.rolcanlogin ORDER BY r.rolname, m.rolname" ;;
        D-08)
            if [[ "$2" != *"신규 비밀번호의 기본 암호 방식: "* || "$2" == *"직접 조회하지 못해"* ]]; then
                dbms_reference_rows 'password_encryption' "SELECT 'CIIP:REF:'||current_setting('password_encryption')"
            fi ;;
        D-10)
            if [[ "$2" != *"수신 설정: listen_addresses:"* ]]; then
                dbms_reference_rows 'listen_addresses' "SELECT 'CIIP:REF:'||COALESCE(NULLIF(current_setting('listen_addresses'),''),'TCP 비활성')"
                dbms_reference_rows '원격 HBA 규칙 (순서, DB, 역할, 주소, 마스크, 인증)' "SELECT 'CIIP:REF:'||concat_ws(' ',COALESCE(row_to_json(r)->>'rule_number',line_number::text),database,user_name,address,netmask,auth_method)
                    FROM pg_catalog.pg_hba_file_rules r WHERE type LIKE 'host%' AND error IS NULL
                    AND current_setting('listen_addresses') !~ '^[ ,]*(localhost|127[.]0[.]0[.]1|::1)?([ ,]+(localhost|127[.]0[.]0[.]1|::1))*[ ,]*$'
                    ORDER BY COALESCE((row_to_json(r)->>'rule_number')::int,line_number)"
            fi ;;
        D-14)
            if pg_has_submission || [[ "$2" == *"미확인"* || "$2" == *"확인 불가"* ]]; then
                printf '%s\n' '- 참고 서버 경로·권한: 확인 불가 (대상 서버에서 SHOW config_file; SHOW hba_file; SHOW ident_file; SHOW data_directory; SHOW log_directory; 각 경로의 ls -ld 및 ACL 확인)'
            fi ;;
        D-20)
            while IFS= read -r ref_role; do
                [[ "$ref_role" == "1:미승인: "?* ]] || continue
                ref_key=$(pg_hex "${ref_role#1:미승인: }") || continue
                [[ "$ref_key" =~ ^[0-9a-fA-F]+$ ]] || continue
                ref_keys+="${ref_keys:+,}'$ref_key'"
            done <<< "${role_rows:-}"
            if [[ -n "$ref_keys" ]]; then
                dbms_reference_rows '미승인 소유자·스키마·객체·유형' "SELECT 'CIIP:REF:'||regexp_replace(concat_ws(' / ',r.rolname,n.nspname,o.obj,o.kind),'[[:cntrl:]]','?','g')
                    FROM (SELECT relnamespace ns,relname obj,relkind::text kind,relowner owner_id FROM pg_catalog.pg_class
                        UNION ALL SELECT pronamespace,proname,'routine',proowner FROM pg_catalog.pg_proc
                        UNION ALL SELECT oid,nspname,'schema',CASE WHEN pg_get_userbyid(nspowner)='pg_database_owner'
                            THEN (SELECT datdba FROM pg_catalog.pg_database WHERE datname=current_database()) ELSE nspowner END FROM pg_catalog.pg_namespace) o
                    JOIN pg_catalog.pg_namespace n ON n.oid=o.ns JOIN pg_catalog.pg_roles r ON r.oid=o.owner_id
                    WHERE left(n.nspname,3)<>'pg_' AND n.nspname<>'information_schema' AND encode(convert_to(r.rolname,'UTF8'),'hex') IN ($ref_keys)"
            fi ;;
    esac
}

pg_note_public() {
    local databases db rows seen=0
    local -a opts=(-XAt -w -v ON_ERROR_STOP=1 -U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then opts+=(-h "$DB_HOST"); fi
    databases=$(pg_scope_read "$(pg_database_inventory)") || return 1
    while IFS= read -r db; do
        [[ "$db" == CIIP:DB:?* ]] || continue
        db=${db#CIIP:DB:}
        [[ "$db" != *=* && "$db" != *://* && "$db" != *[[:cntrl:]]* ]] || return 1
        rows=$(PGDATABASE="$db" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$db" "${opts[@]}" -c "$1") || return 1
        printf '%s\n' "$rows"
        seen=1
    done <<< "$databases"
    [[ "$seen" == 1 ]]
}

pg_note_file() {
    if [[ "${PGDATA:-}" == /* && -z "${PGHOSTADDR:-}${PGSERVICE:-}" &&
          "${DB_HOST:-${PGHOST:-localhost}}" == localhost ]]; then
        dbms_note_config "$PGDATA/$1" "점검 호스트 PGDATA/$1 (줄 번호)" pg
    else printf -- '- 참고 PGDATA/%s: 확인 불가 (로컬 경로 미확인)\n' "$1"; fi
}

dbms_extra_notes() {
    local location
    case "$1" in
        D-01)
            dbms_note_host
            ciip_display_name location "${PGDATA:-미지정}"
            printf -- '- 참고 입력 PGDATA: %s\n' "$location"
            if (( ! ref_count )); then
                dbms_reference_rows 'postgres 역할 / rolcanlogin' "SELECT 'CIIP:REF:postgres / '||rolcanlogin::text FROM pg_catalog.pg_roles WHERE rolname='postgres'"
            fi ;;
        D-04)
            dbms_reference_rows '슈퍼유저 이름 / usesysid / usecreatedb / userepl / usebypassrls / valuntil / useconfig' "SELECT 'CIIP:REF:'||regexp_replace(concat_ws(' / ',usename,usesysid,usecreatedb,userepl,coalesce(row_to_json(u)->>'usebypassrls','확인 불가'),coalesce(valuntil::text,'NULL'),
                coalesce((SELECT string_agg(c,', ') FROM unnest(useconfig) c),'NULL')),'[[:cntrl:]]','?','g') FROM pg_catalog.pg_user u WHERE usesuper ORDER BY usename" ;;
        D-14)
            dbms_note_paths "$2"
            while IFS= read -r location; do
                [[ "$location" =~ ^-\ 로그\ 디렉터리\ (/.*):\ [0-7]{3,4}(\ .*)?$ && -d "${BASH_REMATCH[1]}" ]] || continue
                dbms_note_directory '로그 폴더의 파일' "${BASH_REMATCH[1]}"
                break
            done <<< "$2" ;;
        D-02|D-06)
            dbms_reference_rows '역할 / rolcanlogin / rolsuper' "SELECT 'CIIP:REF:'||regexp_replace(rolname,'[[:cntrl:]]','?','g')||' / '||rolcanlogin::text||' / '||rolsuper::text FROM pg_catalog.pg_roles ORDER BY rolname" ;;
        D-10)
            if command -v ip >/dev/null; then dbms_note_command '점검 호스트 IPv4' ip -4 addr show
            else dbms_note_command '점검 호스트 인터페이스' ifconfig -a; fi
            pg_note_file pg_hba.conf
            dbms_reference_rows 'port / inet_server_addr / inet_server_port / inet_client_addr' "SELECT 'CIIP:REF:'||concat_ws(' / ',current_setting('port'),coalesce(inet_server_addr()::text,'NULL'),coalesce(inet_server_port()::text,'NULL'),coalesce(inet_client_addr()::text,'NULL'))"
            dbms_reference_rows 'HBA 행 / 인증 옵션' "SELECT 'CIIP:REF:'||line_number||' / '||CASE WHEN error IS NOT NULL THEN '형식 확인 필요' ELSE regexp_replace(array_to_string(options,', '),'[[:cntrl:]]','?','g') END FROM pg_catalog.pg_hba_file_rules WHERE error IS NOT NULL OR array_length(options,1)>0 ORDER BY line_number" ;;
        D-11)
            dbms_reference_rows 'PUBLIC 권한 DB / 부여자 / 스키마 / 테이블 / 권한 / 재부여 / 계층' "SELECT 'CIIP:REF:'||regexp_replace(concat_ws(' / ',current_database(),grantor,table_schema,table_name,privilege_type,is_grantable,with_hierarchy),'[[:cntrl:]]','?','g') FROM information_schema.table_privileges WHERE grantee='PUBLIC' ORDER BY table_schema,table_name,privilege_type" ;;
        D-25) dbms_reference_rows '빌드 정보' "SELECT 'CIIP:REF:'||version()" ;;
        D-26)
            pg_note_file postgresql.conf
            dbms_reference_rows '로그 설정' "SELECT 'CIIP:REF:'||name||'='||setting FROM pg_catalog.pg_settings WHERE name LIKE 'log\_%' OR name IN ('logging_collector','pgaudit.log') ORDER BY name" ;;
    esac
    return 0
}
