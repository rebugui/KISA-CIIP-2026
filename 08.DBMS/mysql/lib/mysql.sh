#!/bin/bash
DBMS_PRODUCT=MYSQL
source "$SCRIPT_DIR/lib/catalog_review.sh" || return 1

catalog_endpoint() {
    if [[ "${DB_HOST:-localhost}" == localhost && -z "${DB_PORT:-}" ]]; then
        printf 'localhost:socket:%s' "${MYSQL_UNIX_PORT:-default}"
    else
        printf '%s:%s' "${DB_HOST:-localhost}" "${DB_PORT:-3306}"
    fi
}

dbms_fields() {
    case "$1" in
        D-01) echo DEFAULT_CREDENTIAL_REVIEW ;;
        D-02) echo APPROVED_ACCOUNTS ;;
        D-03) echo PASSWORD_MAX_DAYS PASSWORD_MIN_LENGTH ;;
        D-04) echo APPROVED_ADMIN_GRANTS ;;
        D-06) echo ACCOUNT_USAGE_EVIDENCE ;;
        D-11) echo SYSTEM_TABLE_APPROVED_ADMINS ;;
        D-17) echo AUDIT_ACCESS_REVIEW ;;
        D-18) echo MANDATORY_ROLE_REVIEW ;;
        D-21) echo GRANT_OPTION_APPROVED_ADMINS ;;
        D-26) echo AUDIT_POLICY_REVIEW ;;
    esac
    case "$1" in
        D-02|D-06) if [[ -z "${mysql_account_catalog_available:-}" ]]; then echo CATALOG_ACCOUNTS; fi ;;
    esac
}

catalog_field_guide() {
    case "$1" in
        ACCOUNT_USAGE_EVIDENCE) echo '계정 이름과 사용 구분(INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN)을 탭으로 구분' ;;
        APPROVED_ADMIN_GRANTS) echo '승인 계정과 권한을 user@host|SYSTEM:ADMIN 등 기관 목록 형식으로 한 줄씩 입력' ;;
        AUDIT_ACCESS_REVIEW) echo '감사 대상 접근 권한 검토 결과 RESTRICTED 또는 EXPOSED 한 줄' ;;
        AUDIT_POLICY_REVIEW) echo '감사 이벤트와 보존 검토 결과 MATCH 또는 GAP 한 줄' ;;
        DEFAULT_CREDENTIAL_REVIEW) echo '기본 계정 변경 기록에 따라 CHANGED 또는 UNCHANGED 한 줄' ;;
        MANDATORY_ROLE_REVIEW) echo '필수 역할 권한 검토 결과 RESTRICTED 또는 PRIVILEGED 한 줄' ;;
        PASSWORD_MAX_DAYS) echo '기관 정책에서 승인한 최대 사용 일수 숫자 한 줄' ;;
        PASSWORD_MIN_LENGTH) echo '기관 정책에서 승인한 최소 길이 숫자 한 줄' ;;
        *) echo '승인된 user@host 계정을 한 줄에 하나씩 입력' ;;
    esac
}
dbms_target || return 1

run_mysql_catalog() {
    local user="$1" password="$2"
    shift 2
    local -a options=(--batch --skip-column-names --connect-timeout=5
        -h "${DB_HOST:-localhost}" -P "${DB_PORT:-3306}" -u "$user")

    if [[ -n "${DB_PORT:-}" ]]; then
        options+=(--protocol=TCP)
    fi
    if [[ -n "$password" ]]; then
        local -x MYSQL_PWD="$password"
    fi
    mysql "${options[@]}" "$@"
}

mysql_account_rows_sql() {
    cat <<'SQL'
SELECT CONCAT('CIIP:D02:COUNT:', COUNT(*), ':END')
FROM mysql.user WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
UNION ALL
SELECT CONCAT('CIIP:D02:ACCOUNT:', User, '@', Host, ':END')
FROM mysql.user WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
  AND User NOT REGEXP '[[:cntrl:]]' AND Host NOT REGEXP '[[:cntrl:]]'
  AND INSTR(User, '@') = 0 AND INSTR(Host, '@') = 0
  AND INSTR(User, CHAR(92)) = 0 AND INSTR(Host, CHAR(92)) = 0;
SQL
}

mysql_print_account_export() {
    local target
    target=$(printf %s "$DBMS_TARGET" | od -An -v -tx1 | tr -d '[:space:]') || return 1
    printf "SELECT 'CIIP:MYSQL:D02:%s:BEGIN';\n" "$target"
    printf "%s\n" "SELECT CONCAT('CIIP:MYSQL:SERVER_UUID:', @@GLOBAL.server_uuid, ':END');"
    mysql_account_rows_sql
    printf "%s\n" "SELECT 'CIIP:MYSQL:D02:COMPLETE';"
}

mysql_valid_uuid() {
    [[ "$1" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]]
}

mysql_read_account_export() {
    local file="$1" uuid="${CIIP_MYSQL_SERVER_UUID:-}" target
    [[ -f "$file" && -r "$file" && ! -L "$file" ]] || return 1
    [[ $(wc -c < "$file") -le 8388608 ]] || return 1
    if [[ -z "$uuid" ]]; then
        uuid=$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e 'SELECT @@GLOBAL.server_uuid' </dev/null 2>/dev/null) || return 1
    fi
    mysql_valid_uuid "$uuid" || return 1
    target=$(printf %s "$DBMS_TARGET" | od -An -v -tx1 | tr -d '[:space:]') || return 1
    mysql_parse_account_rows "$file" "$target" "$uuid"
}

mysql_parse_account_rows() {
    LC_ALL=C awk -v target="${2:-}" -v uuid="${3:-}" '
        { sub(/\r$/, "") }
        target != "" && NR == 1 { if ($0 != "CIIP:MYSQL:D02:" target ":BEGIN") bad=1; next }
        target != "" && NR == 2 { if (tolower($0) != "ciip:mysql:server_uuid:" tolower(uuid) ":end") bad=1; next }
        done { bad=1; next }
        target != "" && $0 == "CIIP:MYSQL:D02:COMPLETE" { done=1; next }
        /^CIIP:D02:COUNT:[1-9][0-9]*:END$/ {
            if (count++) bad=1
            split($0, fields, ":"); expected=fields[4]; print; next
        }
        /^CIIP:D02:ACCOUNT:[^@]*@[^@]+:END$/ && $0 !~ /[[:cntrl:]]/ {
            if (seen[$0]++) bad=1
            rows++; print; next
        }
        { bad=1 }
        END { if (bad || (target != "" && !done) || count!=1 || !rows || rows!=expected) exit 1 }
    ' < "$1"
}

dbms_requires_document() { [[ "$1" != CATALOG_ACCOUNTS ]]; }

dbms_input_guide() {
    if [[ "$2" == CATALOG_ACCOUNTS ]]; then
        printf '%s\n' '같은 MySQL 인스턴스에서 DBA가 mysql --batch --skip-column-names로 아래 SQL을 실행한 결과 전체를 제출하세요. 인스턴스 UUID는 자산대장이나 서버의 auto.cnf와 대조합니다.'
        mysql_print_account_export
    else
        catalog_approval_guide "$@"
    fi
}

dbms_extract() {
    if [[ "$1" != CATALOG_ACCOUNTS ]]; then catalog_approval_extract "$@"; return; fi
    if [[ -z "${CIIP_MYSQL_SERVER_UUID:-}" ]]; then
        local uuid
        uuid=$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e 'SELECT @@GLOBAL.server_uuid' </dev/null 2>/dev/null) || uuid=""
        if ! mysql_valid_uuid "$uuid"; then
            printf '%s\n' '해당 대상의 자산대장 또는 auto.cnf에서 독립 확인한 server_uuid를 입력하세요. Enter로 생략합니다.' >&2
            IFS= read -r uuid || return 1
        fi
        mysql_valid_uuid "$uuid" || return 1
        export CIIP_MYSQL_SERVER_UUID="$uuid"
    fi
    mysql_read_account_export "$2" >/dev/null && cat "$2"
}

dbms_record_approval() {
    if [[ "$1" != CATALOG_ACCOUNTS ]]; then catalog_approval_record "$1"; fi
}

dbms_auto_catalog() {
    # Both checks use the same server-wide login list. A live list needs no DBA prompt.
    if mysql_account_rows_sql | run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" > "$1/mysql-accounts" 2>/dev/null &&
       mysql_parse_account_rows "$1/mysql-accounts" >/dev/null; then
        : > "$1/asked-CATALOG_ACCOUNTS"
    fi
}

with_mysql_login_inventory() (
    local policy="$1" diagnosis="$2" snapshot
    shift 2
    snapshot=$(mktemp) || return 1
    trap 'rm -f -- "$snapshot"' EXIT
    if mysql_account_rows_sql | run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" > "$snapshot" 2>/dev/null &&
       mysql_parse_account_rows "$snapshot" >/dev/null; then
        local mysql_account_catalog_available=1
        "$diagnosis" "$snapshot" "$policy" "$@"
    elif mysql_read_account_export "${CIIP_MYSQL_CATALOG_ACCOUNTS:-}" > "$snapshot"; then
        local mysql_submitted_catalog=1
        "$diagnosis" "$snapshot" "$policy" "$@"
    else
        "$diagnosis" "" "$policy" "$@"
    fi
)

collect_mysql_audit_inventory() {
    run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e "
        SELECT IF(@@GLOBAL.general_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
               IF(@@GLOBAL.slow_query_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
               EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.PLUGINS
                       WHERE PLUGIN_NAME IN ('audit_log','server_audit') AND PLUGIN_STATUS = 'ACTIVE'),
               @@GLOBAL.log_output,
               IF(@@GLOBAL.sql_log_off, 1, 0)
    " 2>/dev/null
}

diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants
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
    anchor="${3-$anchor}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]]; then
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" awk -v prefix="CIIP:${evidence_id}:" -v field="$field" \
            -v allow_empty="$allow_empty" -v policy_available="$policy_available" -v bom=$'\xef\xbb\xbf' '
            BEGIN { anchor=ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"] }
            function invalid_value(value) {
                return value == "" || value ~ /[[:cntrl:]]/ ||
                    (field == "GRANT" && value !~ /^[^|]+\|(BUILTIN|(SYSTEM|ROLE):[^|]+)$/)
            }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            { sub(/\r$/, ""); if (index($0, bom)) invalid=1 }
            FILENAME == ARGV[1] {
                if (invalid_value($0)) invalid=1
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
                if (prefix == "CIIP:D21:" && $0 == "PUBLIC") {
                    public_grants++
                    if (policy_available && !(key in approved)) excess++
                } else if ((policy_available && !(key in approved)) || (anchor == "" && $0 == "PUBLIC")) {
                    excess++
                }
                next
            }
            { invalid=1 }
            END {
                if (invalid || count_seen != 1 || inventory_size != observed || (!policy_available && observed && !public_grants)) exit 1
                required_count=split(anchor, required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in seen)) exit 1
                }
                print observed+0, excess+0, public_grants+0
            }
        ' /dev/fd/3 /dev/fd/4 3< "$policy_input" 4< "$evidence_file")"; then
            read -r observed excess public_grants <<< "$counts"
            evidence="확인한 ${label} ${observed}건, 승인 목록에 없는 항목 ${excess}건"
            if (( public_grants )); then
                result="VULNERABLE"
                status="취약"
                evidence="확인한 ${label} ${observed}건, PUBLIC 재부여 권한 ${public_grants}건"
                if (( policy_available )); then
                    evidence+=", 승인 목록에 없는 항목 ${excess}건"
                fi
                summary="카탈로그 조회 결과에서 PUBLIC의 객체 권한 재부여를 확인했습니다."
            elif (( excess )); then
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            else
                result="GOOD"
                status="양호"
                if (( observed )); then
                    summary="조회한 ${label} 기록이 모두 승인 목록에 포함됩니다."
                else
                    summary="전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다."
                fi
            fi
        else
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if [[ -z "$policy_file" ]]; then
            evidence="승인 목록 경로 미지정."
        elif [[ ! -f "$policy_file" || ! -r "$policy_file" ]]; then
            evidence="승인 목록 읽기 실패."
        elif ! command -v mysql >/dev/null 2>&1; then
            evidence="mysql 클라이언트를 PATH에서 찾을 수 없어 카탈로그를 조회하지 못했습니다."
        elif [[ ! -r "$evidence_file" || ! -f "$evidence_file" ]]; then
            evidence="카탈로그 조회 결과 파일을 확보하지 못했습니다."
        else
            evidence="조회된 카탈로그 행과 승인 목록의 형식·건수 대조를 완료하지 못했습니다."
        fi
    fi

    if [[ "${mysql_submitted_catalog:-}" == 1 ]]; then
        evidence+="${evidence:+$'\n'}DBA 제출 계정 목록의 접속 대상, 서버 UUID, 전체 행 수를 확인했습니다."
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only vendor account inventory export" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose_mysql_account_inventory() (
    local policy="$1" anchor="$2"
    with_mysql_account_inventory "$policy" diagnose_dbms_account_inventory "$anchor"
)
