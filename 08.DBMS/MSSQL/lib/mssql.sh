#!/bin/bash
DBMS_PRODUCT=MSSQL
source "$SCRIPT_DIR/lib/catalog_review.sh" || return 1
case "${1:-}" in
    --print-evidence-sql|--print-sql) ;;
    *) command_log_start ;;
esac

# Missing rows still require the DBA prompt even when the report contains
# a failed sqlcmd invocation. Only the pre-format facts used to suppress it.
mssql_no_rows='- SQL 조회 결과: 확인 불가'
# Names behind the counts of a direct query. They are shown only and never change the result.
mssql_item_names() {
    local sql rows line display label
    sql=$(LC_ALL=C awk '{ sub(/\r$/,"") } $0=="-- END " c {on=0} on {print} $0=="-- BEGIN " c {on=1}' \
        c="${1//-/} NAMES" "$SCRIPT_DIR/lib/mssql_catalog.sql") && [[ -n "$sql" ]] || return 1
    rows=$(mssql_live_query "$sql" "$mssql_database") || return 1
    case "$1" in
        D-03|D-05|D-09) label="해당 계정" ;;
        D-08) label="위반 또는 확인 필요 계정" ;;
        D-10) label="수신 주소" ;;
        D-20) label="개체와 소유자" ;;
        D-23) label="sysadmin 구성원" ;;
        D-26) label="로그인 감사 수준" ;;
        *) label="부여된 권한" ;;
    esac
    while IFS= read -r line; do
        line="${line%$'\r'}"
        [[ "$line" == CIIP:NAME:*:END ]] || continue
        line="${line#CIIP:NAME:}"
        ciip_display_name display "${line%:END}"
        if [[ "$1" == D-26 ]]; then
            case "$display" in
                0) display="0 (없음)" ;;
                1) display="1 (성공한 로그인만)" ;;
                2) display="2 (실패한 로그인만)" ;;
                3) display="3 (실패한 로그인과 성공한 로그인 모두)" ;;
                NULL) display="값 없음" ;;
            esac
        fi
        printf '\n- %s: %s' "$label" "$display"
    done <<< "$rows"
}

mssql_save_result() {
    local facts="$6" names missing
    if [[ -z "$facts" ]]; then facts="$mssql_no_rows"; fi
    case "$1" in
        D-03|D-05|D-08|D-09|D-10|D-11|D-17|D-18|D-20|D-21|D-24)
            if [[ "$facts" != "$mssql_no_rows" && "$facts" != *"확인 불가"* ]]; then
                if [[ -s "${CIIP_COMMAND_LOG:-}.submissions" ]]; then
                    facts+=$'\n- 상세 이름: 이름은 제출 자료에 없음 (집계만 제공)'
                elif [[ "$4" != GOOD ]]; then
                    if names=$(mssql_item_names "$1"); then facts+="$names"
                    else facts+=$'\n- 상세 이름: 조회하지 못함'; fi
                fi
            fi ;;
        D-23|D-26)
            # Neither value is part of the DBA rows, and neither changes the result.
            missing="sysadmin 구성원"
            if [[ "$1" == D-26 ]]; then missing="로그인 감사 수준"; fi
            if [[ "$facts" == "$mssql_no_rows" || "$4" == GOOD ]]; then :
            elif [[ -s "${CIIP_COMMAND_LOG:-}.submissions" ]]; then facts+=$'\n'"- $missing: 제출 자료에 없음"
            elif names=$(mssql_item_names "$1") && [[ -n "$names" ]]; then facts+="$names"
            else facts+=$'\n'"- $missing: 조회하지 못함"; fi ;;
    esac
    if ! command -v sqlcmd >/dev/null 2>&1; then facts+=$'\n- sqlcmd: 명령 없음'; fi
    catalog_save_result "${@:1:5}" "$facts" "" "${@:8}"
}

catalog_endpoint() {
    printf '%s:%s' "${DB_HOST:-localhost}" "${DB_PORT:-1433}"
}

dbms_fields() {
    case "$1" in
        D-02) echo APPROVED_LOGINS ;;
        D-04) echo APPROVED_ADMIN_GRANTS ;;
        D-06) echo ACCOUNT_USAGE_EVIDENCE ;;
        D-25) echo APPROVED_BUILD ;;
    esac
    # A comparison error used to have the same DBA prompt as a missing result.
    local retry_prefix="$mssql_no_rows"
    case "$1" in D-02|D-04|D-06) retry_prefix='- SQL 조회 결과:' ;; esac
    # The auto pass stores validated result JSON for the batch review.
    if [[ -n "${2:-}" ]] && { [[ -n "${3:-}" && "$3" != "$retry_prefix"* ]] ||
        { [[ -f "$2/auto-$1" ]] && LC_ALL=C grep -Eq '^  "command_result": "[^"\\]' "$2/auto-$1" &&
          ! LC_ALL=C grep -Fq "  \"command_result\": \"$retry_prefix" "$2/auto-$1"; }; }; then
        return 0
    fi
    case "$1" in
        D-02|D-06) echo CATALOG_D02 ;;
        D-01|D-03|D-04|D-05|D-08|D-09|D-10|D-11|D-13|D-16|D-17|D-18|D-20|D-21|D-23|D-24|D-25|D-26)
            echo "CATALOG_${1//-/}" ;;
    esac
}

catalog_field_guide() {
    case "$1" in
        APPROVED_LOGINS) echo '승인된 SQL Server 로그인 이름을 한 줄에 하나씩 입력' ;;
        APPROVED_ADMIN_GRANTS) echo '기관이 승인한 로그인과 권한을 카탈로그 행 형식으로 한 줄씩 입력' ;;
        ACCOUNT_USAGE_EVIDENCE) echo '로그인과 사용 구분(INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN)을 탭으로 구분' ;;
        APPROVED_BUILD) echo '공급사 권고와 대조한 기관 승인 빌드 번호를 한 줄로 입력' ;;
    esac
}
dbms_target || return 1

# A batch can override the selected database for each of these four items.
# Encode its name so history comparisons preserve whitespace, quotes and UTF-8.
mssql_database=master
case "${BASH_SOURCE[1]##*/}" in
    D18_check.sh|D20_check.sh|D21_check.sh|D26_check.sh)
        mssql_database="${1:-${CIIP_MSSQL_DATABASE:-master}}"
        CIIP_REPORT_INSTANCE="db-$(printf '%s' "$mssql_database" | od -An -v -tx1 | tr -d '[:space:]')"
        ;;
    *) CIIP_REPORT_INSTANCE=server ;;
esac

mssql_live_query() {
    local query="$1" database="${2:-master}"
    if ! command -v sqlcmd >/dev/null 2>&1; then
        command_none "sqlcmd 명령 없음"
        return 127
    fi
    local host="${DB_HOST:-localhost}" port="${DB_PORT:-1433}"
    local password="${DB_PASSWORD:-${SQLCMDPASSWORD:-}}"
    local -a client=(sqlcmd -S "tcp:$host,$port" -d "$database" -b -l 0 -h -1 -W)
    if [[ -n "${DB_USER:-}" ]]; then
        client+=(-U "$DB_USER")
    else
        client+=(-E)
    fi
    if [[ "${CIIP_MSSQL_TRUST_SERVER_CERT:-0}" == 1 ]]; then
        client+=(-C)
    fi
    SQLCMDPASSWORD="$password" dbms_client_exec SQLCMDPASSWORD "" "${client[@]}" -Q "SET NOCOUNT ON; $query" </dev/null 2>/dev/null
}

dbms_unchecked_targets() {
    local rows
    # D-07 scans every server process.
    case "$1" in D-07) return 0 ;; esac
    if [[ -z "${DB_HOST:-}${DB_PORT:-}" ]]; then
        rows=$(dbms_other_processes 'SQL Server 인스턴스' '^sqlservr$') || return 1
        if [[ -n "$rows" ]]; then printf '%s' "$rows"; return 0; fi
    fi
    case "$1" in
        D-01|D-04|D-08|D-16|D-23|D-24|D-25)
            local field
            field="CIIP_MSSQL_CATALOG_$(mssql_catalog_code "$1")"
            [[ -n "${!field:-}" ]] || return 0
            # query_mssql_catalog prefers non-blank live rows over the submitted file.
            rows=$(mssql_live_query "$(mssql_item_sql)") && [[ -n "${rows//[[:space:]]/}" ]] && return 0
            printf '%s' 'DBA 제출 자료만으로는 양호로 판정하지 않습니다. 점검기가 DB에서 직접 조회한 결과가 필요합니다.'
            return 0
            ;;
        D-02|D-06) ;;
        *) return 0 ;;
    esac
    # Submitted rows alone cannot show whether other databases exist.
    local submitted_only='DBA 제출 자료만으로는 다른 데이터베이스를 확인할 수 없습니다.'
    if ! command -v sqlcmd >/dev/null 2>&1; then
        printf '%s' "$submitted_only"
        return 0
    fi
    rows=$(mssql_live_query "SELECT CONCAT('CIIP:CONTAINED:', COUNT(*), ':END') FROM sys.databases WHERE containment <> 0;") || {
        # An unreachable server means the submitted rows were judged.
        local var="CIIP_MSSQL_CATALOG_$(mssql_catalog_code "$1")"
        [[ -n "${!var:-}" ]] && ! mssql_live_query "SELECT 'CIIP:PING';" >/dev/null || return 1
        printf '%s' "$submitted_only"
        return 0
    }
    rows=$(tr -d '[:space:]' <<< "$rows")
    [[ "$rows" =~ ^CIIP:CONTAINED:([0-9]+):END$ ]] || return 1
    if (( BASH_REMATCH[1] > 0 )); then
        printf '자체 인증 사용자를 둘 수 있는 포함 데이터베이스가 %s개 있습니다. 데이터베이스 사용자를 확인하세요.' "${BASH_REMATCH[1]}"
    fi
}

mssql_login_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1 BEGIN
        WITH accounts AS (
            SELECT name FROM sys.server_principals
            WHERE type IN ('S','U','G','E','X') AND is_disabled = 0
        )
        SELECT CONCAT('CIIP:D02:COUNT:', COUNT(*), ':END') FROM accounts
        UNION ALL
        SELECT CONCAT('CIIP:D02:ACCOUNT:', name, ':END') FROM accounts
        WHERE name NOT LIKE '%' + CHAR(10) + '%' AND name NOT LIKE '%' + CHAR(13) + '%';
    END;
SQL
}

mssql_catalog_code() {
    if [[ "$1" == D-06 ]]; then printf D02; else printf '%s' "${1//-/}"; fi
}

mssql_print_evidence_sql() {
    local code
    code=$(mssql_catalog_code "$1")
    cat <<SQL
SET NOCOUNT ON;
SELECT 'CIIP:MSSQL:$code:BEGIN';
SELECT CONCAT('CIIP:MSSQL:HOST:', CONVERT(nvarchar(128), SERVERPROPERTY('MachineName')), ':END');
SELECT CONCAT('CIIP:MSSQL:ADDRESS:', CONVERT(varchar(48), CONNECTIONPROPERTY('local_net_address')), ':END');
SELECT CONCAT('CIIP:MSSQL:PORT:', CONVERT(varchar(5), CONNECTIONPROPERTY('local_tcp_port')), ':END');
SELECT CONCAT('CIIP:MSSQL:DATABASE:', CONVERT(varchar(512), CONVERT(varbinary(256), DB_NAME()), 2), ':END');
SQL
    mssql_item_sql
    printf "SELECT 'CIIP:MSSQL:%s:END';\n" "$code"
}

dbms_requires_document() { [[ "$1" != CATALOG_* ]]; }

dbms_input_guide() {
    if [[ "$2" == CATALOG_* ]]; then
        printf '%s\n' 'DBA는 같은 인스턴스의 점검 대상 DB에 TCP로 연결해 아래 SQL을 실행하고 전체 결과를 제출하세요. sqlcmd의 -h -1 -W 옵션으로 헤더를 생략합니다.' >&2
        case "$1" in
            D-18|D-20|D-21|D-26) printf '%s\n' '항목의 첫 인수로 선택한 DB에서 실행하세요. 생략 시 CIIP_MSSQL_DATABASE 또는 master를 사용합니다.' >&2 ;;
            *) printf '%s\n' 'master 데이터베이스에서 실행하세요.' >&2 ;;
        esac
        bash "$SCRIPT_DIR/${1//-/}_check.sh" --print-evidence-sql
    else
        catalog_approval_guide "$@"
    fi
}

dbms_record_approval() {
    if [[ "$1" != CATALOG_* ]]; then catalog_approval_record "$1"; fi
}

# Keep the original scope for validation against the child check's database.
dbms_extract() {
    if [[ "$1" != CATALOG_* ]]; then catalog_approval_extract "$@"; return; fi
    mssql_read_export "$2" "${1#CATALOG_}" "" >/dev/null && cat -- "$2"
}

mssql_read_export() {
    local path="$1" code="$2" database="$3" expected_db="" host="${DB_HOST:-localhost}" machine ip
    [[ -r "$path" && -f "$path" && ! -L "$path" ]] || return 1
    [[ $(wc -c < "$path") -le 8388608 ]] || return 1
    dbms_submission "$path"
    dbms_used_material "CATALOG_$code" "$path"
    machine="$host"; ip="$host"
    case "$host" in
        localhost|127.0.0.1|::1) machine=$(get_hostname) || return 1; ip="" ;;
    esac
    if [[ -n "$database" ]]; then
        expected_db=$(printf %s "$database" | iconv -f UTF-8 -t UTF-16LE | od -An -v -tx1 | tr -d '[:space:]') || return 1
        [[ -n "$expected_db" ]] || return 1
    fi
    LC_ALL=C CIIP_CODE="$code" CIIP_MACHINE="$machine" CIIP_IP="$ip" CIIP_PORT="${DB_PORT:-1433}" CIIP_DB="$expected_db" awk '
        BEGIN {
            code=ENVIRON["CIIP_CODE"]; machine=ENVIRON["CIIP_MACHINE"]; ip=ENVIRON["CIIP_IP"]
            port=ENVIRON["CIIP_PORT"]; db=ENVIRON["CIIP_DB"]
        }
        function value(prefix,    token) {
            token="CIIP:MSSQL:" prefix ":"
            if (index($0,token)!=1 || $0 !~ /:END$/) { bad=1; return "" }
            return substr($0,length(token)+1,length($0)-length(token)-4)
        }
        { sub(/\r$/,""); sub(/^[ \t]+/,""); sub(/[ \t]+$/,"") }
        !NF { next }
        { n++ }
        n==1 { if ($0!="CIIP:MSSQL:" code ":BEGIN") bad=1; next }
        n==2 { actual_host=value("HOST"); if (actual_host !~ /^[A-Za-z0-9_.-]+$/) bad=1; next }
        n==3 { actual_ip=value("ADDRESS"); if (actual_ip !~ /^[0-9A-Fa-f:.]+$/) bad=1; next }
        n==4 { actual_port=value("PORT"); if (actual_port !~ /^[0-9]+$/ || "p" actual_port!="p" port) bad=1; next }
        n==5 {
            hex=value("DATABASE")
            if (hex !~ /^[0-9A-Fa-f]+$/ || length(hex)%4 || length(hex)>512 || (db!="" && "db:" tolower(hex)!="db:" db)) bad=1
            if (tolower(actual_host)!=tolower(machine) && (ip=="" || actual_ip!=ip)) bad=1
            next
        }
        $0=="CIIP:MSSQL:" code ":END" { if (done++) bad=1; next }
        { if (done || index($0,"CIIP:" code ":")!=1 || $0 !~ /:END$/ || $0 ~ /[[:cntrl:]]/) bad=1; rows++; print }
        END { if (bad || !rows || done!=1) exit 1 }
    ' < "$path"
}

query_mssql_catalog() {
    local query="$1" database="${2:-master}" code field rows
    code=$(mssql_catalog_code "$ITEM_ID")
    field="CIIP_MSSQL_CATALOG_$code"
    if rows=$(mssql_live_query "$query" "$database") && [[ -n "${rows//[[:space:]]/}" ]]; then
        printf '%s\n' "$rows"
    elif [[ -n "${!field:-}" ]]; then
        rows=$(mssql_read_export "${!field}" "$code" "$database") || return 1
        printf '%s\n' "$rows"
    else
        return 1
    fi
}

dbms_reference_fetch() {
    [[ ! -s "${CIIP_COMMAND_LOG:-}.submissions" ]] && mssql_live_query "$1" "$mssql_database"
}

dbms_report_reference() {
    local ref_query ref_label
    case "$1" in
        D-21|D-25)
            if [[ "$1" == D-21 ]]; then ref_label='DB 목록·다른 DB의 WITH GRANT OPTION'
            else ref_label='제품 업데이트'; fi
            if ref_query=$(LC_ALL=C awk '{ sub(/\r$/,"") } $0=="-- END " c {on=0} on {print} $0=="-- BEGIN " c {on=1}' \
                    c="${1//-/} REFERENCE" "$SCRIPT_DIR/lib/mssql_catalog.sql") && [[ -n "$ref_query" ]]; then
                dbms_reference_rows "$ref_label" "$ref_query"
            else
                printf -- '- 참고 %s: 확인 불가 (조회문 없음)\n' "$ref_label"
            fi ;;
        D-26)
            if [[ "$2" == *"로그인 감사 수준: 제출 자료에 없음"* ]]; then
                printf '%s\n' '- 참고 로그인 감사 수준: 확인 불가 (대상 SQL Server 속성의 보안 탭에서 로그인 감사 확인)'
            fi ;;
        D-03|D-05|D-09)
            printf '%s\n' '- 참고 Windows 정책: 확인 불가 (대상 Windows에서 net accounts 및 D-03의 secedit 확인)' ;;
    esac
}

dbms_extra_notes() {
    local tag="${1//-/}" label statement
    case "$1" in
        D-02) tag=HASHES; label='로그인별 비활성·비밀번호 해시' ;;
        D-01|D-16) tag=SA; label='sa 정책·만료·비활성' ;;
        D-03|D-05|D-09) tag=LOGINS; label='로그인별 정책·만료·비활성' ;;
        D-06) label='비활성 SQL 로그인' ;;
        D-08) label='제품 버전·수준·에디션' ;;
        D-11) label='public 개체 권한' ;;
        D-13)
            [[ "$2" != *"호스트 OS: Linux"* ]] || return 0
            label='서버 기본 레지스트리 보기의 시스템 DSN / 드라이버' ;;
        D-18) label='public·guest 스키마 개체 / 소유자' ;;
        D-23) label='sysadmin 구성원·유형 및 xp_cmdshell public 권한' ;;
        D-24) label='레지스트리 프로시저별 실행 권한' ;;
        *) return 0 ;;
    esac
    if statement=$(LC_ALL=C awk '{ sub(/\r$/,"") } $0=="-- END " c {on=0} on {print} $0=="-- BEGIN " c {on=1}' \
        c="$tag REFERENCE" "$SCRIPT_DIR/lib/mssql_catalog.sql") && [[ -n "$statement" ]]; then
        dbms_reference_rows "$label" "$statement"
    else printf -- '- 참고 %s: 확인 불가 (조회문 없음)\n' "$label"; fi
}
