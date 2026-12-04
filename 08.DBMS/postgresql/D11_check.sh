#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-11
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : DBA이외의인가되지않은사용자가시스템테이블에접근할수없도록설정
# @Description : 불필요한 접속 경로 제한 및 접근 통제
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

get_hostname() {
    # 방법 1: hostname 명령 (대부분의 시스템)
    if command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null && return 0
    fi

    # 방법 2: HOSTNAME 환경변수 (Docker 컨테이너 등)
    if [ -n "${HOSTNAME:-}" ]; then
        echo "$HOSTNAME"
        return 0
    fi

    # 방법 3: /etc/hostname 파일 (Linux)
    if [ -f /etc/hostname ]; then
        cat /etc/hostname 2>/dev/null | tr -d '\n' && return 0
    fi

    # 방법 4: uname -n (POSIX 표준)
    if command -v uname >/dev/null 2>&1; then
        uname -n 2>/dev/null && return 0
    fi

    # 모든 방법 실패 시
    echo "unknown"
    return 1
}

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

escape_json_string() {
    LC_ALL=C awk '
        BEGIN {
            for (code = 1; code < 32; code++) {
                escapes[sprintf("%c", code)] = sprintf("\\u%04x", code)
            }
            escapes["\t"] = "\\t"
            escapes["\r"] = "\\r"
            escapes["\\"] = "\\\\"
            escapes["\""] = "\\\""
        }
        {
            if (NR > 1) printf "%s", "\\n"
            for (i = 1; i <= length($0); i++) {
                char = substr($0, i, 1)
                printf "%s", (char in escapes ? escapes[char] : char)
            }
        }
    ' <<< "$1"
}

generate_json_content() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    local field
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        printf -v "$field" '%s' "$(escape_json_string "${!field}")"
    done

    local hostname
    hostname=$(escape_json_string "$(get_hostname)")

    cat << EOF
{
  "item_id": "${item_id}",
  "item_name": "${item_name}",
  "inspection": {
    "summary": "${inspection_summary}",
    "status": "${status}"
  },
  "final_result": "${final_result}",
  "command": "${command_executed}",
  "command_result": "${command_result}",
  "guideline": {
    "purpose": "${guideline_purpose}",
    "security_threat": "${guideline_threat}",
    "judgment_criteria_good": "${guideline_criteria_good}",
    "judgment_criteria_bad": "${guideline_criteria_bad}",
    "remediation": "${guideline_remediation}"
  },
  "timestamp": "$(result_timestamp)",
  "hostname": "${hostname}"
}
EOF
}

create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    mkdir -p "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${TIMESTAMP}"
}

save_json_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"           # 양호, 취약, 수동진단, N/A
    local final_result="$4"      # GOOD, VULNERABLE, MANUAL, N/A
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    # JSON 결과 생성 (generate_json_content 함수 호출 - escaping 포함)
    local json_content=$(generate_json_content \
        "${item_id}" \
        "${item_name}" \
        "${status}" \
        "${final_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${guideline_purpose}" \
        "${guideline_threat}" \
        "${guideline_criteria_good}" \
        "${guideline_criteria_bad}" \
        "${guideline_remediation}")

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content"
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    printf '%s\n' "$json_content" > "${result_path}.json" || return 1

    # JSON 유효성 검증 (jq가 있을 경우)
    if command -v jq &>/dev/null; then
        if ! jq empty "${result_path}.json" &>/dev/null; then
            echo "❌ 치명적 오류: JSON 유효성 검증 실패" >&2
            echo "파일: ${result_path}.json" >&2
            return 1
        fi
    fi

    echo "${result_path}.json"
}

save_text_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="${8:-}"
    local guideline_threat="${9:-}"
    local guideline_criteria_good="${10:-}"
    local guideline_criteria_bad="${11:-}"
    local guideline_remediation="${12:-}"

    # Run-all 모드: 파일 생성 안함
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    # Appendix C 형식으로 텍스트 결과 생성 (PC run_all 표준 형식)
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    cat > "${result_path}.txt" << EOF || return 1
============================================================
[${item_id}] ${item_name}
============================================================
[${item_id}-START]

${inspection_summary}

[현황]
1) 진단 확인
command: ${command_executed}
command_result:
${command_result}

[${item_id}-END]

[${item_id}]Result : ${final_result}

[참고]
진단 목적: ${guideline_purpose}
보안 위협: ${guideline_threat}
양호 기준: ${guideline_criteria_good}
취약 기준: ${guideline_criteria_bad}
조치 방법: ${guideline_remediation}

============================================================
EOF

    echo "${result_path}.txt"
}

save_dual_result() {
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        save_json_result "$@"
        return $?
    fi

    # 개별 실행 모드: 파일로 저장 후 경로 출력
    local text_path
    save_json_result "$@" >/dev/null || return 1
    text_path=$(save_text_result "$@") || return 1

    #echo "JSON: ${json_path}"
    #echo "Text: ${text_path}"

    # 텍스트 파일 내용 출력 (사용자가 바로 확인 가능)
    echo ""
    #echo "============================================================"
    #echo "📄 상세 진단 결과"
    #echo "============================================================"
    cat "${text_path}"
}

verify_result_saved() {
    local item_id="$1"
    # Run-all 모드: 파일 확인 건너뜀
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일 존재 확인
    local result_path
    result_path=$(create_result_file_path "${item_id}") || exit 1
    if [ ! -f "${result_path}.json" ] || [ ! -f "${result_path}.txt" ]; then
        echo "❌ 치명적 오류: 결과 파일 생성 실패" >&2
        echo "예상 경로: ${result_path}" >&2
        exit 1
    fi
    echo ""
    echo "결과 파일 저장 확인: ${result_path}.{json,txt}"
    echo ""

}

scan_postgresql_catalogs() {
    local query="$1" pattern="$2" zero="$3" databases database state
    local checked=0 findings=0 incomplete=0
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    local list_query="SELECT 'CIIP:DB:' || CASE
        WHEN datname !~ '[[:cntrl:]]' THEN datname ELSE '' END
        FROM pg_catalog.pg_database WHERE datallowconn ORDER BY datname;"

    if databases="$(PGDATABASE=postgres PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" psql -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -c "$list_query" </dev/null 2>/dev/null)"; then
        while IFS= read -r database; do
            if [[ ! "$database" =~ ^CIIP:DB:([^[:cntrl:]]+)$ ]]; then
                incomplete=$((incomplete + 1))
                continue
            fi
            database="${BASH_REMATCH[1]}"
            # Treat catalog names as database names, never connection strings.
            if state="$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" psql -XAt -w -v ON_ERROR_STOP=1 \
                "${connection[@]}" -c "$query" </dev/null 2>/dev/null)" &&
                [[ "$state" =~ $pattern ]]; then
                checked=$((checked + 1))
                if [[ "$state" != "$zero" ]]; then findings=$((findings + 1)); fi
            else
                incomplete=$((incomplete + 1))
            fi
        done <<< "$databases"
    else
        incomplete=1
    fi
    printf '%s %s %s\n' "$checked" "$findings" "$incomplete"
}


ITEM_ID="D-11"
ITEM_NAME="DBA이외의인가되지않은사용자가시스템테이블에접근할수없도록설정"
SEVERITY="상"

GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

diagnose() {
    local checked=0 findings=0 incomplete=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 PostgreSQL 시스템 카탈로그의 유효 권한을 확인하세요."
    local query="WITH catalog_relations AS (
        SELECT c.oid, c.relname, c.relowner, c.relacl FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'pg_catalog' AND c.relkind IN ('r','p','v','m','f')
    ), protected AS (
        SELECT oid FROM catalog_relations WHERE relname IN ('pg_authid', 'pg_shadow')
    ), catalog_acl AS (
        SELECT oid, relowner, 0 AS subid, relacl AS acl FROM catalog_relations WHERE relacl IS NOT NULL
        UNION ALL
        SELECT c.oid, c.relowner, a.attnum, a.attacl FROM catalog_relations c
        JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
        WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
    ), added_grants AS (
        SELECT DISTINCT current_acl.grantee
        FROM catalog_acl c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.acl) current_acl
        LEFT JOIN pg_catalog.pg_init_privs init ON init.classoid = 'pg_catalog.pg_class'::regclass
            AND init.objoid = c.oid AND init.objsubid = c.subid
        WHERE current_acl.grantee <> c.relowner
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.aclexplode(init.initprivs) original
              WHERE original.grantee IN (0, current_acl.grantee)
                AND original.privilege_type = current_acl.privilege_type
                AND (original.is_grantable OR NOT current_acl.is_grantable)
          )
    ), privileged AS (
        SELECT candidate.oid FROM pg_catalog.pg_roles candidate
        WHERE EXISTS (
            SELECT 1 FROM protected p
            WHERE has_table_privilege(candidate.oid, p.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
               OR has_any_column_privilege(candidate.oid, p.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
        )
    )
    SELECT 'CIIP:D11:' || (SELECT COUNT(*) FROM protected) || ':' ||
        COUNT(*) FILTER (WHERE EXISTS (
            SELECT 1 FROM privileged p WHERE p.oid = r.oid OR pg_has_role(r.oid, p.oid,
                CASE WHEN current_setting('server_version_num')::integer >= 160000
                     THEN 'SET' ELSE 'MEMBER' END)
        )) || ':' ||
        COUNT(*) FILTER (WHERE EXISTS (
            SELECT 1 FROM added_grants a
            WHERE CASE WHEN a.grantee = 0 THEN TRUE ELSE
                pg_has_role(r.oid, a.grantee, 'USAGE') OR pg_has_role(r.oid, a.grantee,
                    CASE WHEN current_setting('server_version_num')::integer >= 160000
                         THEN 'SET' ELSE 'MEMBER' END)
            END
        )) || ':END'
    FROM pg_catalog.pg_roles r WHERE r.rolcanlogin AND NOT r.rolsuper;"
    read -r checked findings incomplete < <(scan_postgresql_catalogs "$query" \
        '^CIIP:D11:2:(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9}):END$' 'CIIP:D11:2:0:0:END')
    evidence="확인한 데이터베이스 ${checked}개 / 비관리자 접근 확인 ${findings}개 / 추가 확인 ${incomplete}개"
    if (( findings )); then
        result="VULNERABLE" status="취약"
        summary="보호된 인증 카탈로그 또는 추가된 카탈로그 권한에 비관리자 접근이 확인되었습니다."
    elif (( checked && ! incomplete )); then
        result="GOOD" status="양호"
        summary="접속 가능한 모든 데이터베이스에서 대상 카탈로그에 대한 비관리자 접근이 확인되지 않았습니다."
    else
        summary="일부 데이터베이스의 카탈로그 권한을 확인할 수 없습니다."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only PostgreSQL effective catalog privileges and initial ACLs" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
