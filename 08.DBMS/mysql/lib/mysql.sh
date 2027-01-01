#!/bin/bash
DBMS_PRODUCT=MYSQL
source "$SCRIPT_DIR/lib/catalog_review.sh" || return 1
[[ "${1:-}" == --print-evidence-sql ]] || ! type command_log_start >/dev/null 2>&1 || command_log_start

if [[ $# == 1 && "$1" == --print-evidence-sql ]]; then
    case "${BASH_SOURCE[1]##*/}" in
        D07_check.sh)
            printf '%s\n' 'D-07은 실행 중인 SQL 연결과 로컬 OS 프로세스 증적을 함께 사용합니다. 별도 DBA 세션 제출용 SQL은 제공하지 않습니다.' >&2
            exit 2 ;;
        D12_check.sh|D14_check.sh|D15_check.sh|D16_check.sh|D19_check.sh|D20_check.sh|D22_check.sh|D23_check.sh|D24_check.sh)
            printf '%s\n' '이 항목은 SQL 조회를 사용하지 않습니다.' >&2
            exit 2 ;;
    esac
fi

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
        D-03) echo PASSWORD_MAX_DAYS PASSWORD_MIN_LENGTH PASSWORD_MIN_NUMBER_COUNT PASSWORD_MIN_MIXED_CASE_COUNT PASSWORD_MIN_SPECIAL_CHAR_COUNT ;;
        D-04) echo APPROVED_ADMIN_GRANTS ;;
        D-06) echo ACCOUNT_USAGE_EVIDENCE ;;
        D-11) echo SYSTEM_TABLE_APPROVED_ADMINS ;;
        D-17) echo AUDIT_ACCESS_REVIEW ;;
        D-18) echo MANDATORY_ROLE_REVIEW ;;
        D-21) echo GRANT_OPTION_APPROVED_ADMINS ;;
        D-26) echo AUDIT_POLICY_REVIEW ;;
    esac
    case "$1" in
        D-01|D-03|D-04|D-05|D-08|D-09|D-10|D-11|D-13|D-17|D-18|D-21|D-25|D-26)
            [[ -n "${mysql_rows_ready:-}" ]] || echo "CATALOG_${1//-/}" ;;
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
        PASSWORD_MIN_NUMBER_COUNT) echo '기관 정책의 숫자 최소 개수 한 줄(요구하지 않으면 0)' ;;
        PASSWORD_MIN_MIXED_CASE_COUNT) echo '기관 정책의 영문 대·소문자 각 최소 개수 한 줄(요구하지 않으면 0)' ;;
        PASSWORD_MIN_SPECIAL_CHAR_COUNT) echo '기관 정책의 특수문자 최소 개수 한 줄(요구하지 않으면 0)' ;;
        *) echo '승인된 user@host 계정을 한 줄에 하나씩 입력' ;;
    esac
}
dbms_target || return 1

dbms_unchecked_targets() {
    # 최초 판정 자료의 출처를 사용한다. 같은 SQL의 재실행 성공은 제출 자료를 검증하지 않는다.
    case "$1" in
        D-17|D-18|D-21)
            if [[ "${mysql_display_submitted:-0}" == 1 || "${mysql_submitted_catalog:-0}" == 1 ]]; then
                printf 'DBA 제출 자료만으로는 양호를 확정할 수 없습니다.'
                return 0
            fi ;;
    esac
    # D-07 scans every server process; D-14 judges the option files named by the user.
    case "$1" in D-07|D-14) return 0 ;; esac
    [[ "${DB_HOST:-localhost}" == localhost && -z "${DB_PORT:-}" && -z "${MYSQL_UNIX_PORT:-}" ]] || return 0
    dbms_other_processes 'MySQL 인스턴스' '^(mysqld|mariadbd)$'
}

run_mysql_catalog() {
    local user="$1" password="$2" password_name="" stdin_sql=""
    shift 2
    local -a options=(--batch --skip-column-names
        -h "${DB_HOST:-localhost}" -P "${DB_PORT:-3306}" -u "$user")

    if [[ -n "${DB_PORT:-}" ]]; then
        options+=(--protocol=TCP)
    fi
    if [[ -n "$password" ]]; then
        local -x MYSQL_PWD="$password"
    fi
    if ! command -v mysql >/dev/null 2>&1; then
        command_none "mysql 클라이언트를 PATH에서 찾을 수 없음"
        return 127
    fi
    if [[ -n "${MYSQL_PWD:-}" ]]; then password_name=MYSQL_PWD; fi
    if (( $# == 0 )); then stdin_sql=$(mysql_account_rows_sql) || return 1; fi
    dbms_client_exec "$password_name" "$stdin_sql" mysql "${options[@]}" "$@"
}

# Append display-only rows to a variable. They never change the decision.
# mysql_details 변수명 "제목" "SQL"
mysql_details() {
    local _md_user="${DB_USER:-root}" _md_password="${DB_PASSWORD:-}" _md_rows _md_line _md_text=""
    if [[ "$ITEM_ID" == D-01 ]]; then
        _md_user="${DB_ADMIN_USER:-$_md_user}"; _md_password="${DB_ADMIN_PASS:-$_md_password}"
    fi
    if [[ "${mysql_display_submitted:-0}" == 1 ]]; then
        _md_text=$'\n'"- $2: 직접 조회하지 못해 이름을 표시할 수 없음 (DBA에게 제출 시점의 $2 목록 확인 요청)"
    elif ! _md_rows=$(run_mysql_catalog "$_md_user" "$_md_password" -e "$3" </dev/null 2>/dev/null); then
        _md_text=$'\n'"- $2: 직접 조회하지 못해 이름을 표시할 수 없음"
    elif [[ -z "$_md_rows" ]]; then
        _md_text=$'\n'"- $2: 없음"
    else
        while IFS= read -r _md_line; do
            ciip_display_name _md_line "$_md_line"
            _md_text+=$'\n'"- $2: $_md_line"
        done <<< "$_md_rows"
    fi
    printf -v "$1" '%s%s' "${!1}" "$_md_text"
}

mysql_account_rows_sql() {
    cat <<'SQL'
SELECT CONCAT('CIIP:D02:COUNT:', COUNT(*), ':END')
FROM mysql.user WHERE NOT (User IN ('mysql.sys','mysql.session','mysql.infoschema') AND Host = 'localhost')
UNION ALL
SELECT CONCAT('CIIP:D02:ACCOUNT:', User, '@', Host, ':END')
FROM mysql.user WHERE NOT (User IN ('mysql.sys','mysql.session','mysql.infoschema') AND Host = 'localhost')
  AND User NOT REGEXP '[[:cntrl:]]' AND Host NOT REGEXP '[[:cntrl:]]'
  AND INSTR(User, '@') = 0 AND INSTR(Host, '@') = 0
  AND INSTR(User, CHAR(92)) = 0 AND INSTR(Host, CHAR(92)) = 0
/*!50706 UNION ALL
SELECT CONCAT('CIIP:D02:LOCKED:', User, '@', Host, ':END')
FROM mysql.user WHERE (account_locked = 'Y' OR plugin = 'mysql_no_login')
  AND NOT (User IN ('mysql.sys','mysql.session','mysql.infoschema') AND Host = 'localhost')
  AND User NOT REGEXP '[[:cntrl:]]' AND Host NOT REGEXP '[[:cntrl:]]'
  AND INSTR(User, '@') = 0 AND INSTR(Host, '@') = 0
  AND INSTR(User, CHAR(92)) = 0 AND INSTR(Host, CHAR(92)) = 0 */
/*M!100402 UNION ALL
SELECT CONCAT('CIIP:D02:LOCKED:', User, '@', Host, ':END')
FROM mysql.global_priv WHERE JSON_VALUE(Priv, '$.account_locked') IN ('1', 'true')
  AND User NOT REGEXP '[[:cntrl:]]' AND Host NOT REGEXP '[[:cntrl:]]'
  AND INSTR(User, '@') = 0 AND INSTR(Host, '@') = 0
  AND INSTR(User, CHAR(92)) = 0 AND INSTR(Host, CHAR(92)) = 0 */;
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
    dbms_submission "$file"
    [[ $(wc -c < "$file") -le 8388608 ]] || return 1
    if [[ -z "$uuid" ]]; then
        uuid=$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e 'SELECT @@GLOBAL.server_uuid' </dev/null 2>/dev/null) || return 1
    fi
    mysql_valid_uuid "$uuid" || return 1
    target=$(printf %s "$DBMS_TARGET" | od -An -v -tx1 | tr -d '[:space:]') || return 1
    mysql_parse_account_rows "$file" "$target" "$uuid"
}

mysql_parse_account_rows() {
    # 잠긴 계정 행은 D-02에서만 쓴다. 이 행이 없는 이전 제출 자료도 그대로 받는다.
    LC_ALL=C awk -v target="${2:-}" -v uuid="${3:-}" -v item="${ITEM_ID:-}" '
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
        /^CIIP:D02:LOCKED:[^@]*@[^@]+:END$/ && $0 !~ /[[:cntrl:]]/ {
            if (locked[$0]++) bad=1
            if (item == "D-02") print
            next
        }
        { bad=1 }
        END { for (row in locked) { sub(/^CIIP:D02:LOCKED:/, "CIIP:D02:ACCOUNT:", row); if (!(row in seen)) bad=1 }
              if (bad || (target != "" && !done) || count!=1 || !rows || rows!=expected) exit 1 }
    ' < "$1"
}

dbms_requires_document() { [[ "$1" != CATALOG_* ]]; }

dbms_input_guide() {
    if [[ "$2" == CATALOG_* ]]; then
        printf '%s\n' '같은 MySQL 인스턴스에서 DBA가 mysql --batch --skip-column-names로 아래 SQL을 실행한 결과 전체를 제출하세요. 인스턴스 UUID는 자산대장이나 서버의 auto.cnf와 대조합니다.'
        if [[ "$2" == CATALOG_ACCOUNTS ]]; then mysql_print_account_export
        else bash "$SCRIPT_DIR/${1//-/}_check.sh" --print-evidence-sql; fi
    else
        catalog_approval_guide "$@"
    fi
}

dbms_extract() {
    if [[ "$1" != CATALOG_* ]]; then catalog_approval_extract "$@"; return; fi
    if [[ -z "${CIIP_MYSQL_SERVER_UUID:-}" ]]; then
        local uuid
        uuid=$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e 'SELECT @@GLOBAL.server_uuid' </dev/null 2>/dev/null) || uuid=""
        if ! mysql_valid_uuid "$uuid"; then
            printf '%s\n' '해당 대상의 자산대장 또는 auto.cnf에서 독립 확인한 server_uuid를 입력하세요. Enter로 이 자료의 적용을 건너뜁니다.' >&2 || :
            if ! IFS= read -r uuid; then CIIP_INPUT_ENDED=1; return 1; fi
        fi
        mysql_valid_uuid "$uuid" || return 1
        export CIIP_MYSQL_SERVER_UUID="$uuid"
    fi
    if [[ "$1" == CATALOG_ACCOUNTS ]]; then mysql_read_account_export "$2" >/dev/null || return 1
    else mysql_read_item_export "$2" "${1#CATALOG_}" >/dev/null || return 1; fi
    cat -- "$2"
}

dbms_record_approval() {
    if [[ "$1" != CATALOG_* ]]; then catalog_approval_record "$1"; fi
}

dbms_auto_catalog() {
    export mysql_catalog_workspace="$1"
    ciip_run_item mysql_collect_accounts "$1"
}

mysql_collect_accounts() {
    # Both checks use the same server-wide login list. A live list needs no DBA prompt.
    if mysql_account_rows_sql | run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" > "$1/mysql-accounts" 2>/dev/null &&
       mysql_parse_account_rows "$1/mysql-accounts" >/dev/null; then
        : > "$1/asked-CATALOG_ACCOUNTS"
    fi
}

with_mysql_login_inventory() (
    local policy="$1" diagnosis="$2" snapshot mysql_query_note="" rows
    shift 2
    snapshot=$(mktemp) || return 1
    trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
    if mysql_account_rows_sql | run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" > "$snapshot" 2>/dev/null; then
        if rows=$(mysql_parse_account_rows "$snapshot"); then
            printf '%s\n' "$rows" > "$snapshot"
            local mysql_account_catalog_available=1
            "$diagnosis" "$snapshot" "$policy" "$@"
            return
        fi
        mysql_query_note="조회 결과 형식·건수 확인 불가"
    elif command -v mysql >/dev/null 2>&1; then
        mysql_query_note="직접 조회 실패"
    fi
    if mysql_read_account_export "${CIIP_MYSQL_CATALOG_ACCOUNTS:-}" > "$snapshot"; then
        local mysql_submitted_catalog=1
        "$diagnosis" "$snapshot" "$policy" "$@"
    else
        "$diagnosis" "" "$policy" "$@"
    fi
)

mysql_audit_sql() {
    cat <<'SQL'
SELECT IF(@@GLOBAL.general_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
               IF(@@GLOBAL.slow_query_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
               EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.PLUGINS
                       WHERE PLUGIN_NAME IN ('audit_log','server_audit') AND PLUGIN_STATUS = 'ACTIVE'),
               @@GLOBAL.log_output,
               IF(@@GLOBAL.sql_log_off, 1, 0);
SQL
}

diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants review locked policy_error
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
        label="객체 권한 재부여 주체(제품 기본 관리자 제외)"
        allow_empty=1
        if [[ -z "$policy_file" && "${4:-0}" == 1 ]]; then
            policy_input=/dev/null
            policy_available=0
        fi
    fi
    if [[ ! -f "$policy_file" || ! -r "$policy_file" ]]; then
        policy_available=0
        policy_input=/dev/null
    fi
    anchor="${3-$anchor}"
    local result="MANUAL" status="수동진단" evidence="" newline=$'\n'
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]]; then
        if (( policy_available )); then dbms_submission "$policy_input"; fi
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" awk -v prefix="CIIP:${evidence_id}:" -v field="$field" \
            -v allow_empty="$allow_empty" -v policy_available="$policy_available" -v bom=$'\xef\xbb\xbf' '
            BEGIN {
                anchor=ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"]
                needs_approval=(prefix ~ /^CIIP:(D02|D04|D11):/)
            }
            function invalid_value(value) {
                return value == "" || value ~ /[[:cntrl:]]/ ||
                    (field == "GRANT" && value !~ /^[^|]+\|(BUILTIN|(SYSTEM|ROLE):[^|]+)$/)
            }
            function record_name(name,kind,    approval) {
                if (prefix !~ /^CIIP:(D02|D04|D11|D21):/) return
                approval=(!policy_available ? "승인 미확인" : (("account:" name) in approved ? "승인" : "미승인"))
                details[++n]=name " (" kind approval (("account:" name) in locked ? ", 잠김" : "") ")"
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
            /^LOCKED:.+:END$/ && prefix == "CIIP:D02:" {
                sub(/^LOCKED:/, "")
                sub(/:END$/, "")
                if (("account:" $0) in locked) invalid=1
                locked["account:" $0]=1
                next
            }
            /^REVIEW:/ && (prefix == "CIIP:D04:" || prefix == "CIIP:D11:" || prefix == "CIIP:D21:") {
                if ($0 !~ /^REVIEW:.+:END$/ || $0 ~ /[[:cntrl:]]/) { invalid=1; next }
                $0=substr($0, 8)
                sub(/:END$/, "")
                if ("account:" $0 in seen) invalid=1
                seen["account:" $0]=1
                # D-21: 제품 기본 관리자(로컬 root)는 판정에서 제외한다.
                if (prefix == "CIIP:D21:" && $0 ~ /^root@(localhost|127\.0\.0\.1|::1)$/) next
                record_name($0,"검토 대상, ")
                if (prefix == "CIIP:D21:" || !policy_available || !(("account:" $0) in approved)) review++
                next
            }
            /^COUNT:/ {
                count_seen++
                if ($0 !~ /^COUNT:(0|[1-9][0-9]*):END$/ ||
                    ($0 == "COUNT:0:END" && !allow_empty && prefix != "CIIP:D04:")) invalid=1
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
                if (prefix == "CIIP:D21:" && $0 ~ /^root@(localhost|127\.0\.0\.1|::1)$/) { exempted++; next }
                observed++
                # D-02는 잠긴 계정 행까지 모두 읽은 뒤 마지막에 센다.
                if (prefix == "CIIP:D02:") { accounts[observed]=$0; next }
                record_name($0,"")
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
                for (key in locked) if (!(key in seen)) invalid=1
                if (prefix == "CIIP:D02:") for (i=1; i<=observed; i++) {
                    record_name(accounts[i],"")
                    if (!policy_available || ("account:" accounts[i]) in approved) continue
                    if (("account:" accounts[i]) in locked) closed++
                    else excess++
                }
                if (invalid || count_seen != 1 || inventory_size != observed+exempted || (prefix == "CIIP:D04:" && !observed && !review)) exit 1
                if (policy_error && (!observed)) exit 1
                if (needs_approval && policy_available && !policy_rows) exit 1
                required_count=split(anchor, required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in seen)) exit 1
                }
                print observed+0, excess+0, public_grants+0, review+0, closed+0, policy_error+0
                for (i=1; i<=n; i++) print details[i]
            }
        ' /dev/fd/3 /dev/fd/4 3< "$policy_input" 4< "$evidence_file")"; then
            read -r observed excess public_grants review locked policy_error <<< "$counts"
            if [[ "$ITEM_ID" == D-02 ]]; then
                evidence="- 확인한 ${label}: ${observed}건"
                evidence+=$'\n'"- 로그인 가능한 미승인 계정: ${excess}건"
                evidence+=$'\n'"- 미승인이지만 로그인할 수 없는 계정: ${locked}건"
            else
                evidence="- 확인한 ${label}: ${observed}건${newline}- 승인 목록에 없는 항목: ${excess}건"
            fi
            # D-21: 직접 부여는 승인 목록에 있어도 취약 (ROLE 경유는 조회에서 제외).
            if [[ "$ITEM_ID" == D-21 ]] && (( observed )); then
                result="VULNERABLE"
                status="취약"
                evidence="- 확인한 ${label}: ${observed}건"
                if (( public_grants )); then evidence+="${newline}- PUBLIC 재부여 권한: ${public_grants}건"; fi
                if [[ "$policy_error" == 1 ]]; then
                    evidence+=$'\n- 승인 목록: 형식 오류 (승인 여부 미확인)'
                elif (( policy_available )); then
                    evidence+="${newline}- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="ROLE이 아닌 직접 WITH GRANT OPTION 부여를 확인했습니다. 승인 목록 등재 여부와 관계없이 취약입니다."
            elif (( ! policy_available )) && ! { [[ "$ITEM_ID" == D-21 ]] && (( ! observed && ! review )); }; then
                evidence="- 확인한 ${label}: ${observed}건${newline}- 기관 승인 목록: 미제공"
                if [[ "$ITEM_ID" == D-02 ]]; then
                    local reason="경로 미지정"
                    if [[ -n "$policy_file" ]]; then reason="읽기 실패"; fi
                    evidence="- 확인한 ${label}: ${observed}건${newline}- 승인 목록: $reason"
                fi
                summary="조회 결과와 대조할 기관 승인 목록을 지정하세요."
            elif (( public_grants )); then
                result="VULNERABLE"
                status="취약"
                evidence="- 확인한 ${label}: ${observed}건${newline}- PUBLIC 재부여 권한: ${public_grants}건"
                if (( policy_available )); then
                    evidence+="${newline}- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="카탈로그 조회 결과에서 PUBLIC의 객체 권한 재부여를 확인했습니다."
            elif (( excess )); then
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            elif [[ "$ITEM_ID" == D-21 ]] && (( review )); then
                evidence+="${newline}- 추가 확인 대상: ${review}건"
                summary="누구에게도 부여하지 않은 역할이거나 역할·사용자 구분이 불분명한 잠긴 계정에 GRANT OPTION이 있어 확인이 필요합니다."
            elif (( review )); then
                evidence+="${newline}- 추가 확인 대상: ${review}건"
                summary="승인 목록에 없는 잠긴 계정·역할, 보조 시스템 스키마 권한 또는 SHOW DATABASES·REPLICATION CLIENT만 가진 계정이 있어 확인이 필요합니다."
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
                    evidence+=$'\n'"- $label: $display"
                done <<< "${counts#*$'\n'}"
            fi
        else
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if [[ -z "$policy_file" ]]; then
            evidence="- 승인 목록: 경로 미지정"
        elif [[ ! -f "$policy_file" || ! -r "$policy_file" ]]; then
            evidence="- 승인 목록: 읽기 실패"
        elif ! command -v mysql >/dev/null 2>&1; then
            evidence="- 카탈로그 조회: 확인 불가 (mysql 클라이언트를 PATH에서 찾을 수 없음)"
        elif [[ ! -r "$evidence_file" || ! -f "$evidence_file" ]]; then
            evidence="- 카탈로그 조회 결과 파일: 미확보"
        else
            evidence="- 카탈로그 행과 승인 목록: 형식·건수 대조 미완료"
        fi
    fi

    if [[ -n "${mysql_query_note:-}" ]]; then evidence+="${newline}- 카탈로그: $mysql_query_note"; fi
    if [[ "${mysql_submitted_catalog:-}" == 1 ]]; then
        evidence+="${evidence:+$'\n'}- DBA 제출 계정 목록: 접속 대상·서버 UUID·전체 행 수 확인"
    fi
    if ! command -v mysql >/dev/null 2>&1; then evidence+="${newline}- mysql: 명령 없음"; fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

mysql_print_item_export() {
    local target code=${ITEM_ID//-/}
    [[ -n "$DBMS_TARGET" ]] || return 1
    target=$(printf %s "$DBMS_TARGET" | od -An -v -tx1 | tr -d '[:space:]') || return 1
    printf "SELECT 'CIIP:MYSQL:%s:%s:BEGIN';\n" "$code" "$target"
    printf "%s\n" "SELECT CONCAT('CIIP:MYSQL:SERVER_UUID:', @@GLOBAL.server_uuid, ':END');"
    mysql_item_sql
    printf "SELECT 'CIIP:MYSQL:%s:COMPLETE';\n" "$code"
}

# Both input paths pass through the same strict row schema before diagnosis.
mysql_parse_item_rows() {
    local code="$1" target="${2:-}" uuid="${3:-}"
    LC_ALL=C awk -F '\t' -v code="$code" -v target="$target" -v uuid="$uuid" '
        function integer(x) { return x ~ /^(0|[1-9][0-9]*)$/ && length(x)<=9 }
        function version(x) { return x ~ /^[0-9]+[.][0-9]+[.][0-9]+[A-Za-z0-9._+~:-]*$/ && length(x)<=128 }
        { sub(/\r$/, "") }
        target!="" && NR==1 { if ($0!="CIIP:MYSQL:" code ":" target ":BEGIN") bad=1; next }
        target!="" && NR==2 { if (tolower($0)!="ciip:mysql:server_uuid:" tolower(uuid) ":end") bad=1; next }
        done { bad=1; next }
        target!="" && $0=="CIIP:MYSQL:" code ":COMPLETE" { done=1; next }
        code=="D04" || code=="D11" || code=="D21" {
            prefix="CIIP:" code ":"
            if (index($0,prefix "COUNT:")==1) {
                if (count++ || $0 !~ ("^" prefix "COUNT:(0|[1-9][0-9]*):END$")) bad=1
                split($0, fields, ":"); expected=fields[4]+0
            } else if (index($0,prefix "REVIEW:")==1) {
                reviews++
                account=substr($0,length(prefix)+8,length($0)-length(prefix)-11)
                if (code=="D04" && !sub(/[|]SYSTEM:ADMIN$/,"",account)) bad=1
                if ($0 !~ /:END$/ || account !~ /^[^@]*@[^@]+$/ || account ~ /[[:cntrl:]\\|]/ || seen[account]++) bad=1
            } else {
                key=prefix (code=="D04" ? "GRANT:" : "ACCOUNT:")
                if (index($0,key)!=1 || $0 !~ /:END$/) bad=1
                account=substr($0,length(key)+1,length($0)-length(key)-4)
                if (code=="D04" && !sub(/[|]SYSTEM:ADMIN$/,"",account)) bad=1
                if (account !~ /^[^@]*@[^@]+$/ || account ~ /[[:cntrl:]\\|]/ || seen[account]++) bad=1
                rows++
            }
            print; next
        }
        {
            rows++
            if (code=="D01" || code=="D05" || code=="D08" || code=="D09") {
                if (NF!=3 || !integer($1) || !integer($2) || !integer($3) || $2+0>$1+0 ||
                    (code!="D01" && $2+$3>$1+0)) bad=1
            } else if (code=="D03") {
                if ((NF!=9 && NF!=10) || (NF==10 && !integer($10)) || !integer($1) || !integer($2) || !integer($3) || $2+0>$1+0 ||
                    $4 !~ /^(ABSENT|LOW|MEDIUM|STRONG|UNKNOWN)$/) bad=1
                for (i=5;i<=9;i++) if (!integer($i)) bad=1
                if ($9+0>5 || (!$1 && $3+0) || ($4=="ABSENT" && ($5+$6+$7+$8+$9)!=0)) bad=1
            } else if (code=="D10") {
                fields_seen=split($0, parts, "[|]")
                if ((fields_seen!=6 && fields_seen!=7) || parts[1]!~/^[01]$/ || parts[2]=="" ||
                    parts[4]!~/^[01]$/ || !integer(parts[6]) || (fields_seen==7 && !integer(parts[7])) || $0 ~ /[[:cntrl:]]/) bad=1
            } else if (code=="D13") {
                if ($0 !~ /^(Win32|Win64|Windows|Linux|FreeBSD|OpenBSD|NetBSD|SunOS|AIX|HP-UX|Darwin)$/ &&
                    $0 !~ /^(macos|osx|solaris|freebsd)[0-9]+([.][0-9]+)*$/) bad=1
            } else if (code=="D17" || code=="D26") {
                if (NF!=(code=="D17" ? 6 : 5) || (code=="D17" && $6!~/^[012]$/) || $1!~/^[01]$/ || $2!~/^[01]$/ || $3!~/^[01]$/ ||
                    $4!~/^(NONE|TABLE|FILE|TABLE,FILE|FILE,TABLE)$/ || $5!~/^[01]$/) bad=1
            } else if (code=="D18") {
                if ($0 !~ /^[0-3]$/) bad=1
            } else if (code=="D25") {
                if (NF!=1 || !version($1)) bad=1
            } else bad=1
            print
        }
        END {
            if (code=="D04" || code=="D11" || code=="D21") {
                if (count!=1 || rows!=expected || (!rows && code!="D21" && !(code=="D04" && reviews))) bad=1
            } else if (rows!=1) bad=1
            if (bad || (target!="" && done!=1)) exit 1
        }'
}

mysql_read_item_export() {
    local file="$1" code="$2" target uuid="${CIIP_MYSQL_SERVER_UUID:-}"
    [[ -n "$DBMS_TARGET" && -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
    dbms_submission "$file"
    [[ $(wc -c < "$file") -le 8388608 ]] || return 1
    if [[ -z "$uuid" ]]; then
        uuid=$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e 'SELECT @@GLOBAL.server_uuid' </dev/null 2>/dev/null) || return 1
    fi
    mysql_valid_uuid "$uuid" || return 1
    target=$(printf %s "$DBMS_TARGET" | od -An -v -tx1 | tr -d '[:space:]') || return 1
    mysql_parse_item_rows "$code" "$target" "$uuid" < "$file"
}

mysql_item_rows() {
    local code="${ITEM_ID//-/}" user="${DB_USER:-root}" password="${DB_PASSWORD:-}" query rows parsed field
    local query_failed=0 valid_rows=0
    local submitted=0
    field="CIIP_MYSQL_CATALOG_$code"
    if [[ "$code" == D01 ]]; then user="${DB_ADMIN_USER:-$user}"; password="${DB_ADMIN_PASS:-$password}"; fi
    query=$(mysql_item_sql) || return 1
    if ! rows=$(run_mysql_catalog "$user" "$password" -e "$query" </dev/null 2>/dev/null); then
        query_failed=1
        rows=""
        local version
        if declare -F mysql_item_sql57 >/dev/null &&
           version=$(run_mysql_catalog "$user" "$password" -e 'SELECT VERSION()' </dev/null 2>/dev/null) &&
           [[ "$version" =~ ^5\.7\.[0-9]+ && "$version" != *MariaDB* ]]; then
            rows=$(run_mysql_catalog "$user" "$password" -e "$(mysql_item_sql57)" </dev/null 2>/dev/null) || rows=""
        fi
        if [[ "$code" == D25 ]]; then
            # Accounts without performance_schema access can still read the server build.
            rows=$(run_mysql_catalog "$user" "$password" -e 'SELECT VERSION_WITH_UPDATE()' </dev/null 2>/dev/null) ||
                rows=$(run_mysql_catalog "$user" "$password" -e 'SELECT VERSION()' </dev/null 2>/dev/null) || rows=""
        fi
    fi
    if [[ -n "$rows" ]] && parsed=$(mysql_parse_item_rows "$code" <<< "$rows"); then
        valid_rows=1
    elif [[ "$code" == D04 || "$code" == D11 || "$code" == D21 ]]; then
        if [[ "$code" != D21 && "$rows" == "CIIP:$code:COUNT:0:END" ]] && (( ! query_failed )); then
            # mandatory_roles, and for D-11 partial revokes on the mysql schema, hide every account.
            mysql_query_note="조회된 계정 0건, mandatory_roles 설정 확인 필요"
            if [[ "$code" == D11 ]]; then mysql_query_note="조회된 계정 0건, mandatory_roles 설정 또는 mysql 스키마의 부분 권한 취소 확인 필요"; fi
        elif [[ -n "$rows" ]]; then
            mysql_query_note="조회 결과 형식·건수 확인 불가"
        elif (( query_failed )); then
            if command -v mysql >/dev/null 2>&1; then mysql_query_note="직접 조회 실패"; fi
        elif [[ "$code" == D04 || "$code" == D11 ]]; then
            mysql_query_note="빈 응답, mandatory_roles 설정 확인 필요"
        else
            mysql_query_note="빈 응답, 확인 불가"
        fi
    fi
    if (( valid_rows )); then
        if [[ -n "${mysql_catalog_workspace:-}" ]]; then : > "$mysql_catalog_workspace/asked-CATALOG_$code"; fi
    elif [[ -n "${!field:-}" ]] && parsed=$(mysql_read_item_export "${!field}" "$code"); then
        submitted=1
        if [[ "$code" == D04 || "$code" == D11 || "$code" == D21 ]]; then mysql_submitted_catalog=1; fi
    elif [[ -z "$rows" ]] && declare -F mysql_item_sql_basic >/dev/null &&
        rows=$(run_mysql_catalog "$user" "$password" -e "$(mysql_item_sql_basic)" </dev/null 2>/dev/null) &&
        parsed=$(mysql_parse_item_rows "$code" <<< "$rows"); then
        # 부분 조회 결과: DBA 조회 결과 요청을 막지 않도록 asked 표시를 남기지 않는다.
        :
    else
        return 1
    fi
    if (( $# )); then
        mysql_display_submitted=$submitted
        printf -v "$1" '%s' "$parsed"
    else
        printf '%s\n' "$parsed"
    fi
}

with_mysql_item_inventory() (
    local policy="$1" anchor="$2" snapshot mysql_rows_ready mysql_query_note="" mysql_submitted_catalog=0
    snapshot=$(mktemp) || return 1
    trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
    if mysql_item_rows > "$snapshot"; then
        mysql_rows_ready=1
        diagnose_dbms_account_inventory "$snapshot" "$policy" "$anchor"
    else
        diagnose_dbms_account_inventory "" "$policy" "$anchor"
    fi
)

# 판정 SQL과 분리한 표시 전용 조회. 구버전에서 없는 열은 값을 추정하지 않는다.
dbms_reference_fetch() {
    local ref_user="${DB_USER:-root}" ref_pass="${DB_PASSWORD:-}"
    if [[ "$ITEM_ID" == D-01 ]]; then
        ref_user="${DB_ADMIN_USER:-$ref_user}"
        ref_pass="${DB_ADMIN_PASS:-$ref_pass}"
    fi
    run_mysql_catalog "$ref_user" "$ref_pass" -e "$1"
}

dbms_report_reference() {
    local mysql_ref_legacy="" ref_columns ref_access ref_settings ref_privileges
    case "$1" in
        D-01)
            if [[ "$2" != *"- 기본 계정: "* || "$2" == *"직접 조회하지 못해"* ]]; then
                mysql_ref_legacy="SELECT CONCAT('CIIP:REF:root@',Host,', 잠금 확인 불가, Password 열 ',IF(COALESCE(Password,'')='','미설정','설정')) FROM mysql.user WHERE User='root'"
                dbms_reference_rows 'root 상태' "SELECT CONCAT('CIIP:REF:root@',Host,', 잠금 ',account_locked,', 암호 ',IF(plugin IN ('mysql_native_password','sha256_password','caching_sha2_password'),IF(COALESCE(authentication_string,'')='','미설정','설정'),'인증 방식 확인 필요')) FROM mysql.user WHERE User='root'"
            fi ;;
        D-03)
            dbms_reference_rows '비밀번호 변경·만료 확인용 최종 변경일' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': ',COALESCE(CAST(password_last_changed AS CHAR),'확인 불가')) FROM mysql.user WHERE account_locked='N' AND plugin IN ('mysql_native_password','sha256_password','caching_sha2_password')"
            if [[ "$2" != *"- 계정: "* || "$2" == *"직접 조회하지 못해"* ]]; then
                ref_settings="SELECT CONCAT('CIIP:REF:',VARIABLE_NAME,'=',VARIABLE_VALUE) FROM performance_schema.global_variables WHERE REPLACE(LOWER(VARIABLE_NAME),'.','_') IN ('validate_password_policy','validate_password_length','validate_password_mixed_case_count','validate_password_number_count','validate_password_special_char_count')"
                mysql_ref_legacy="${ref_settings/performance_schema/information_schema}"
                dbms_reference_rows '복잡도' "$ref_settings"
                mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',User,'@',Host,': 만료') FROM mysql.user WHERE password_expired='Y'"
                dbms_reference_rows '만료·무제한 예외' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': ',IF(password_expired='Y','만료','무제한')) FROM mysql.user WHERE account_locked='N' AND (password_expired='Y' OR COALESCE(password_lifetime,@@global.default_password_lifetime)=0)"
            fi ;;
        D-04)
            dbms_reference_rows '직접 SUPER (역할 제외)' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': SUPER=',Super_priv) FROM mysql.user ORDER BY User,Host" ;;
        D-08|D-10)
            if [[ "$2" == *"- 활성 계정: 0개"* ]]; then
                printf '%s\n' '- 참고 계정 상세 제외: 활성 계정 없음'
            elif [[ ("$1" == D-08 && "$2" != *"- 계정: "*) || ("$1" == D-10 && "$2" != *"- 계정과 허용 호스트: "*) || "$2" == *"직접 조회하지 못해"* ]]; then
                ref_columns="User,'@',IF(Host='','(모든 호스트)',Host)"
                if [[ "$1" == D-08 ]]; then ref_columns+=",': plugin=',IF(plugin='','기본값',plugin)"; fi
                mysql_ref_legacy="SELECT CONCAT('CIIP:REF:잠금 확인 불가 ',${ref_columns}) FROM mysql.user"
                dbms_reference_rows '계정별 접속 정보' "SELECT CONCAT('CIIP:REF:',${ref_columns}) FROM mysql.user WHERE account_locked='N'"
            fi ;;
        D-11)
            ref_access="Select_priv='Y' OR Insert_priv='Y' OR Update_priv='Y' OR Delete_priv='Y' OR Create_priv='Y' OR Drop_priv='Y' OR Alter_priv='Y' OR Index_priv='Y'"
            ref_privileges="CONCAT_WS(',',IF(Select_priv='Y','SELECT',NULL),IF(Insert_priv='Y','INSERT',NULL),
                IF(Update_priv='Y','UPDATE',NULL),IF(Delete_priv='Y','DELETE',NULL),IF(Create_priv='Y','CREATE',NULL),
                IF(Drop_priv='Y','DROP',NULL),IF(Alter_priv='Y','ALTER',NULL),IF(Index_priv='Y','INDEX',NULL))"
            dbms_reference_rows '시스템 접근 직접 부여 (역할·부분 취소 적용 전)' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': 전역 SELECT=',Select_priv,', 부여=',$ref_privileges) FROM mysql.user WHERE $ref_access
                UNION ALL SELECT CONCAT('CIIP:REF:',User,'@',Host,': DB=',Db,', SELECT=',Select_priv,', 부여=',$ref_privileges) FROM mysql.db WHERE 'mysql' LIKE Db AND ($ref_access)
                UNION ALL SELECT CONCAT('CIIP:REF:',User,'@',Host,': ',Db,'.',Table_name,': ',Table_priv,', 열=',Column_priv) FROM mysql.tables_priv WHERE Db='mysql'" ;;
        D-21)
            dbms_reference_rows '전역 위임' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': Grant_priv=',Grant_priv) FROM mysql.user" ;;
        D-26)
            dbms_reference_rows '감사 플러그인' "SELECT CONCAT('CIIP:REF:',PLUGIN_NAME,': ',PLUGIN_STATUS) FROM information_schema.PLUGINS WHERE LEFT(LOWER(PLUGIN_NAME),9)='audit_log' OR LOWER(PLUGIN_NAME)='server_audit'"
            dbms_reference_rows '로그 파일' "SELECT CONCAT('CIIP:REF:',kind,'=',IF(LOCATE('://',path)>0 OR LOCATE('?',path)>0,'확인 불가',path)) FROM (
                SELECT 'general_log_file' kind,@@global.general_log_file path WHERE @@global.general_log AND FIND_IN_SET('FILE',@@global.log_output)
                UNION ALL SELECT 'slow_query_log_file',@@global.slow_query_log_file WHERE @@global.slow_query_log AND FIND_IN_SET('FILE',@@global.log_output)
                UNION ALL SELECT 'log_error',@@global.log_error) paths WHERE path<>'' AND LOWER(path)<>'stderr'" ;;
    esac
}

# 설치 경로는 서버가 반환하는 basedir와 점검 호스트의 MYSQL_HOME을 구분한다.
dbms_extra_notes() {
    local extra_login="미지정" extra_home extra_vars mysql_ref_legacy=""
    case "$1" in
        D-01)
            ciip_display_name extra_home "${MYSQL_HOME:-미지정}"
            if [[ -n "${DB_ADMIN_PASS:-${DB_PASSWORD:-${MYSQL_PWD:-}}}" ]]; then extra_login=지정; fi
            printf -- '- 참고 MYSQL_HOME: %s\n- 참고 비밀번호 입력: %s\n' "$extra_home" "$extra_login"
            dbms_note_host
            dbms_reference_rows '서버 설치 디렉터리 basedir' "SELECT CONCAT('CIIP:REF:',@@global.basedir)" ;;
        D-02)
            mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',User,'@',Host) FROM mysql.user WHERE Host='localhost' AND User IN ('mysql.sys','mysql.session','mysql.infoschema')"
            dbms_reference_rows '내장 계정 (판정 제외)' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': account_locked=',account_locked) FROM mysql.user WHERE Host='localhost' AND User IN ('mysql.sys','mysql.session','mysql.infoschema')"
            mysql_ref_legacy="SELECT CONCAT('CIIP:REF:이름 ',QUOTE(User),' (0x',HEX(User),'), 호스트 ',QUOTE(Host),' (0x',HEX(Host),')') FROM mysql.user WHERE Host='' OR CONCAT(User,Host) LIKE '%@%' OR LOCATE(CHAR(92),CONCAT(User,Host))>0 OR HEX(CONCAT(User,Host)) REGEXP '^(..)*([01][0-9A-F]|7F)'"
            dbms_reference_rows '특수 문자가 있거나 호스트가 빈 계정' "$mysql_ref_legacy" ;;
        D-03)
            mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',User,'@',Host,': password_expired=',password_expired,', password_lifetime 및 account_locked 확인 불가') FROM mysql.user"
            dbms_reference_rows '계정별 암호 만료·원래 사용 기간·잠금' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': password_expired=',password_expired,', password_lifetime=',IFNULL(CAST(password_lifetime AS CHAR),'NULL'),', account_locked=',account_locked) FROM mysql.user ORDER BY User,Host"
            extra_vars="CONCAT('CIIP:REF:',VARIABLE_NAME,'=',COALESCE(VARIABLE_VALUE,'NULL'))"
            mysql_ref_legacy="SELECT $extra_vars FROM information_schema.GLOBAL_VARIABLES WHERE LOWER(VARIABLE_NAME) LIKE '%vali%' OR LOWER(VARIABLE_NAME) LIKE '%plu%'"
            dbms_reference_rows '전역 변수 (vali·plu)' "SELECT $extra_vars FROM performance_schema.global_variables WHERE LOWER(VARIABLE_NAME) LIKE '%vali%' OR LOWER(VARIABLE_NAME) LIKE '%plu%' ORDER BY VARIABLE_NAME"
            mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',@@global.plugin_dir)"
            dbms_reference_rows 'plugin_dir' "$mysql_ref_legacy" ;;
        D-06)
            if [[ "$2" == *"사용 확인:"* ]]; then dbms_note_usage "${usage:-${CIIP_MYSQL_ACCOUNT_USAGE_EVIDENCE:-}}"; fi
            dbms_reference_rows '내장 계정' "SELECT CONCAT('CIIP:REF:',User,'@',Host) FROM mysql.user WHERE Host='localhost' AND User IN ('mysql.sys','mysql.session','mysql.infoschema')" ;;
        D-07) dbms_note_processes mysqld ;;
        D-08) dbms_reference_rows '잠긴 계정과 인증 플러그인' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': plugin=',IFNULL(plugin,'NULL')) FROM mysql.user WHERE account_locked='Y'" ;;
        D-10)
            mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',User,'@',Host) FROM mysql.db ORDER BY User,Host"
            dbms_reference_rows 'mysql.db 사용자와 호스트' "$mysql_ref_legacy"
            mysql_ref_legacy=""
            dbms_reference_rows '잠긴 사용자와 호스트' "SELECT CONCAT('CIIP:REF:',User,'@',Host) FROM mysql.user WHERE account_locked='Y'" ;;
        D-14) dbms_note_metadata /etc/my.cnf '점검 호스트 /etc/my.cnf 권한·소유·크기·수정 시각' ;;
        D-26)
            dbms_note_config /etc/my.cnf '점검 호스트 /etc/my.cnf' mysql
            extra_vars="CONCAT('CIIP:REF:',VARIABLE_NAME,'=',COALESCE(VARIABLE_VALUE,'NULL'))"
            mysql_ref_legacy="SELECT $extra_vars FROM information_schema.GLOBAL_VARIABLES WHERE LOWER(VARIABLE_NAME) LIKE '%log%' OR LOWER(VARIABLE_NAME) LIKE '%version%'"
            dbms_reference_rows '버전 및 로그 전역 변수' "SELECT $extra_vars FROM performance_schema.global_variables WHERE LOWER(VARIABLE_NAME) LIKE '%log%' OR LOWER(VARIABLE_NAME) LIKE '%version%' ORDER BY VARIABLE_NAME"
            mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',PLUGIN_NAME,' / ',PLUGIN_STATUS,' / ',PLUGIN_TYPE,' / ',IFNULL(PLUGIN_LIBRARY,'NULL'),' / ',PLUGIN_LICENSE) FROM information_schema.PLUGINS ORDER BY PLUGIN_NAME"
            dbms_reference_rows '플러그인 이름·상태·유형·라이브러리·라이선스' "$mysql_ref_legacy"
            mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',@@global.datadir)"
            dbms_reference_rows 'datadir' "$mysql_ref_legacy" ;;
    esac
    if [[ "$1" == D-03 || "$1" == D-08 || ( "$1" == D-01 && "$extra_first" == 0 ) ]]; then
        local account_filter=""
        if [[ "$1" == D-01 ]]; then account_filter=" WHERE User='root'"; fi
        # caching_sha2_password의 salt에는 제어 문자가 섞일 수 있어 그때만 16진수로 적는다.
        local account_hash="CASE WHEN COALESCE(HASHCOL,'')='' THEN '(빈 값)' WHEN HEX(HASHCOL) REGEXP '^([2-7][0-9A-F])*\$' AND HEX(HASHCOL) NOT REGEXP '^(..)*7F' THEN HASHCOL ELSE CONCAT('0x',HEX(HASHCOL)) END"
        mysql_ref_legacy="SELECT CONCAT('CIIP:REF:',User,'@',Host,': ',${account_hash//HASHCOL/Password}) FROM mysql.user$account_filter ORDER BY User,Host"
        dbms_reference_rows '계정별 인증 플러그인과 비밀번호 해시' "SELECT CONCAT('CIIP:REF:',User,'@',Host,': ',IFNULL(plugin,'NULL'),' / ',${account_hash//HASHCOL/authentication_string}) FROM mysql.user$account_filter ORDER BY User,Host"
    fi
    return 0
}

dbms_extra_row() {
    case "$1" in
        plugin_dir|datadir)
            if [[ "${DB_HOST:-localhost}" == localhost && -z "${DB_PORT:-}" &&
                  "$2" == /* && "$2" != / && "$2" != *[[:cntrl:]]* && "$2" != */../* && -d "$2" ]]; then
                dbms_note_directory "점검 호스트 $1 파일 목록" "$2"
            else printf -- '- 참고 %s 파일 목록: 확인 불가 (로컬 경로 미확인)\n' "$1"; fi ;;
    esac
    return 0
}
