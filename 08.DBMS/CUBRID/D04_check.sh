#!/bin/bash
# KISA CIIP 2026 | CUBRID | D-04 | 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 현재 카탈로그 형식에 맞는 계정 증적을 TSV로 출력합니다.
collect_account_evidence() (
umask 077

database="${1:-}"
account="${2:-dba}"
if [[ $# -lt 1 || $# -gt 2 || ! "$database" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$ ||
      ! "$account" =~ ^[A-Za-z0-9_][A-Za-z0-9_]*$ ]]; then
    echo "Usage: bash ${0##*/} --collect-account-evidence database[@host] [catalog_user]" >&2
    exit 2
fi

client=(csql -C -r -u "$account" -t -N)
catalog=$("${client[@]}" -c "SELECT attr_name FROM db_attribute WHERE class_name = 'db_auth';" "$database")
if ! LC_ALL=C awk '
    /^[[:space:]]*$/ { next }
    !/^[A-Za-z_][A-Za-z0-9_]*$/ || seen[$0]++ { exit 1 }
' <<< "$catalog"; then
    echo "Malformed CUBRID authorization catalog output." >&2
    exit 1
fi
if grep -qx object_name <<< "$catalog" && grep -qx object_type <<< "$catalog" &&
   grep -qx owner_name <<< "$catalog"; then
    query=account_evidence.sql
elif grep -qx class_name <<< "$catalog"; then
    if grep -qx owner_name <<< "$catalog"; then
        query=account_evidence_11_2.sql
    else
        query=account_evidence_legacy.sql
    fi
else
    echo "Could not determine the CUBRID authorization catalog layout." >&2
    exit 1
fi

work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT
snapshot="$work_dir/evidence"
case "$query" in
        account_evidence.sql) cat <<'CUBRID_SQL'
-- KISA CIIP 2026 CUBRID account evidence for D-01, D-02, and D-04.
-- Run with csql in read-only mode using an authorized catalog account.
-- Compare the D-02 and D-04 account names with the approved account inventory.

SELECT 'D-01' AS item_id, name AS account_name,
       CASE WHEN CURRENT_USER = 'DBA' AND password IS NULL THEN 'NO_PASSWORD'
            ELSE 'REVIEW_INITIAL_PASSWORD_AND_POLICY' END AS evidence
FROM db_user
WHERE name IN ('DBA', 'PUBLIC')
ORDER BY name;

SELECT 'D-02' AS item_id, name AS account_name,
       'REVIEW_ACCOUNT_NECESSITY' AS evidence
FROM db_user
ORDER BY name;

SELECT 'D-02', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM db_user;

WITH authorized_users AS (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
)
SELECT 'D-04' AS item_id, name AS account_name, 'REVIEW_DBA_AUTHORIZATION' AS evidence
FROM authorized_users
UNION ALL
SELECT 'D-04', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM authorized_users;

SELECT 'D-18' AS item_id, 'PUBLIC_DBA_ROLE' AS check_name,
       CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END AS observed_count
FROM db_user a, TABLE(a.groups) AS t(role_obj)
WHERE a.name = 'PUBLIC' AND role_obj.name = 'DBA'
UNION ALL
SELECT 'D-18', 'PUBLIC_TABLE_GRANTS', CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END
FROM db_auth a
WHERE a.grantee_name = 'PUBLIC'
  AND a.object_type IN ('CLASS', 'VCLASS')
  AND NOT EXISTS (
      SELECT 1 FROM db_class c
      WHERE c.owner_name = a.owner_name AND c.class_name = a.object_name
        AND c.is_system_class = 'YES'
  );
CUBRID_SQL
            ;;
        account_evidence_11_2.sql) cat <<'CUBRID_SQL'
-- KISA CIIP 2026 CUBRID 11.2 account evidence for D-01, D-02, D-04, and D-18.
-- Run with csql in read-only mode using an authorized catalog account.
-- Compare the D-02 and D-04 account names with the approved account inventory.

SELECT 'D-01' AS item_id, name AS account_name,
       CASE WHEN CURRENT_USER = 'DBA' AND password IS NULL THEN 'NO_PASSWORD'
            ELSE 'REVIEW_INITIAL_PASSWORD_AND_POLICY' END AS evidence
FROM db_user
WHERE name IN ('DBA', 'PUBLIC')
ORDER BY name;

SELECT 'D-02' AS item_id, name AS account_name,
       'REVIEW_ACCOUNT_NECESSITY' AS evidence
FROM db_user
ORDER BY name;

SELECT 'D-02', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM db_user;

WITH authorized_users AS (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
)
SELECT 'D-04' AS item_id, name AS account_name, 'REVIEW_DBA_AUTHORIZATION' AS evidence
FROM authorized_users
UNION ALL
SELECT 'D-04', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM authorized_users;

SELECT 'D-18' AS item_id, 'PUBLIC_DBA_ROLE' AS check_name,
       CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END AS observed_count
FROM db_user a, TABLE(a.groups) AS t(role_obj)
WHERE a.name = 'PUBLIC' AND role_obj.name = 'DBA'
UNION ALL
SELECT 'D-18', 'PUBLIC_TABLE_GRANTS', CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END
FROM db_auth a
WHERE a.grantee_name = 'PUBLIC'
  AND NOT EXISTS (
      SELECT 1 FROM db_class c
      WHERE c.owner_name = a.owner_name AND c.class_name = a.class_name
        AND c.is_system_class = 'YES'
  );
CUBRID_SQL
            ;;
        account_evidence_legacy.sql) cat <<'CUBRID_SQL'
-- KISA CIIP 2026 CUBRID 10.2 and 11.0 account evidence for D-01, D-02, D-04, and D-18.
-- Run with csql in read-only mode using an authorized catalog account.
-- Compare the D-02 and D-04 account names with the approved account inventory.

SELECT 'D-01' AS item_id, name AS account_name,
       CASE WHEN CURRENT_USER = 'DBA' AND password IS NULL THEN 'NO_PASSWORD'
            ELSE 'REVIEW_INITIAL_PASSWORD_AND_POLICY' END AS evidence
FROM db_user
WHERE name IN ('DBA', 'PUBLIC')
ORDER BY name;

SELECT 'D-02' AS item_id, name AS account_name,
       'REVIEW_ACCOUNT_NECESSITY' AS evidence
FROM db_user
ORDER BY name;

SELECT 'D-02', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM db_user;

-- Use derived tables because CUBRID 10.0 does not support WITH.
SELECT 'D-04' AS item_id, name AS account_name, 'REVIEW_DBA_AUTHORIZATION' AS evidence
FROM (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
) authorized_users
UNION ALL
SELECT 'D-04', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
) authorized_users;

SELECT 'D-18' AS item_id, 'PUBLIC_DBA_ROLE' AS check_name,
       CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END AS observed_count
FROM db_user a, TABLE(a.groups) AS t(role_obj)
WHERE a.name = 'PUBLIC' AND role_obj.name = 'DBA'
UNION ALL
SELECT 'D-18', 'PUBLIC_TABLE_GRANTS', CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END
FROM db_auth a
WHERE a.grantee_name = 'PUBLIC'
  AND NOT EXISTS (
      SELECT 1 FROM db_class c
      WHERE c.class_name = a.class_name
        AND c.is_system_class = 'YES'
  );
CUBRID_SQL
            ;;
esac > "$work_dir/$query"
if [[ -t 0 ]]; then
    # CSQL can prompt on the terminal only when file input is not selected.
    "${client[@]}" -c "$(<"$work_dir/$query")" "$database" > "$snapshot"
else
    "${client[@]}" -i "$work_dir/$query" "$database" > "$snapshot"
fi
if ! awk -F '\t' '
    /^[[:space:]]*$/ { next }
    NF != 3 || $2 == "" { invalid++; next }
    $1 == "D-01" && ($2 == "DBA" || $2 == "PUBLIC") &&
        ($3 == "NO_PASSWORD" || $3 == "REVIEW_INITIAL_PASSWORD_AND_POLICY") {
        if (seen_account[$2]++) invalid++
        accounts++
        next
    }
    $1 == "D-02" && $2 == "ACCOUNT_COUNT" && $3 ~ /^[1-9][0-9]*$/ {
        inventory_count_rows++
        expected = $3 + 0
        next
    }
    $1 == "D-02" && $3 == "REVIEW_ACCOUNT_NECESSITY" {
        if (seen_inventory[$2]++) invalid++
        inventory++
        next
    }
    $1 == "D-04" && $2 == "ACCOUNT_COUNT" && $3 ~ /^[1-9][0-9]*$/ {
        admin_count_rows++
        expected_admins = $3 + 0
        next
    }
    $1 == "D-04" && $3 == "REVIEW_DBA_AUTHORIZATION" {
        if (seen_administrators[$2]++) invalid++
        administrators++
        next
    }
    $1 == "D-18" && ($3 == "-1" || $3 ~ /^[0-9]+$/) {
        if ($2 == "PUBLIC_DBA_ROLE" && $3 ~ /^(-1|0|1)$/) {
            public_dba_role = $3
            restricted_role = ($3 == "-1")
            roles++
            next
        }
        if ($2 == "PUBLIC_TABLE_GRANTS" && $3 ~ /^(-1|0|[1-9][0-9]*)$/) {
            restricted_grants = ($3 == "-1")
            grants++
            next
        }
    }
    { invalid++ }
    END {
        if (!restricted_role && public_dba_role != ("PUBLIC" in seen_administrators)) invalid++
        for (admin in seen_administrators)
            if (!(admin in seen_inventory)) invalid++
        exit !(invalid == 0 && accounts == 2 && inventory_count_rows == 1 && inventory == expected &&
               seen_inventory["DBA"] && seen_inventory["PUBLIC"] &&
               admin_count_rows == 1 && administrators == expected_admins && seen_administrators["DBA"] &&
               roles == 1 && grants == 1 && restricted_role == restricted_grants)
    }
' "$snapshot"; then
    echo "Incomplete CUBRID account evidence. Review the client output and catalog privileges." >&2
    exit 1
fi
printf 'CIIP-CUBRID\tTARGET\t%s\n' "$database"
cat "$snapshot"
)

if [[ "${1:-}" == --collect-account-evidence ]]; then
    shift
    collect_account_evidence "$@"
    exit
fi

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

RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

# Run-all 모드 확인 (다중 환경 변수 지원 - PowerShell 표준화)
# 향후 표준: UNIX_RUNALL_MODE 사용 권장
# 하위 호환성: 기존 환경 변수들도 지원 (WS/PC/DBMS_RUNALL_MODE)
is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

# Escape JSON string content while preserving UTF-8 and line boundaries.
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

# JSON 내용만 생성 (T027 - mode check 없음)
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

# 결과 파일 경로 생성 (T026)
# 사용법: create_result_file_path <item_id> [<script_dir>]
# script_dir이 없으면 SCRIPT_DIR 사용 (호환성 유지)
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

# JSON 결과 생성 및 저장 (T027)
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

# 텍스트 결과 생성 및 저장 (T028) - Appendix C 형식 준수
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

# 이중 결과 생성 (JSON + Text)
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

# 결과 파일 존재 확인 (FR-003: 생성 실패 시 exit 1)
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

# Evaluate operator-collected CSQL catalog evidence without loading credentials.

diagnose_cubrid_accounts() {
    local evidence_file="${CIIP_CUBRID_ACCOUNT_EVIDENCE:-}"
    local target="${CIIP_CUBRID_EVIDENCE_TARGET:-}"
    local policy_file="$1" expected_label="$2"
    local counts observed excess count_rows
    local bom=$'\xef\xbb\xbf'
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 DB에서 D04_check.sh --collect-account-evidence 명령으로 증적을 수집한 뒤 CIIP_CUBRID_ACCOUNT_EVIDENCE에 파일을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" ]]; then
        local target_pattern='^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$'
        if [[ ! "$target" =~ $target_pattern ]]; then
            summary="CIIP_CUBRID_EVIDENCE_TARGET에 수집할 때 사용한 database[@host]를 지정하세요."
        elif ! LC_ALL=C awk -F '\t' -v target="$target" -v pattern="$target_pattern" -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                /^[[:space:]]*ERROR:/ { client_error=1 }
                $1 == "CIIP-CUBRID" {
                    sub(/\r$/, "", $3)
                    if (NF != 3 || $2 != "TARGET" || $3 !~ pattern ||
                        ("db:" $3) != ("db:" target)) invalid=1
                    seen++
                }
                END { exit (invalid || seen != 1 || client_error) }
            ' < "$evidence_file"; then
            summary="증적의 대상 DB 표기와 CSQL 조회 오류를 확인한 뒤 증적을 다시 수집하세요."
        elif [[ "$ITEM_ID" == D-01 ]]; then
            if counts="$(awk -F '\t' -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                $1 == "D-01" {
                sub(/\r$/, "", $3)
                if (NF != 3 || $2 !~ /^(DBA|PUBLIC)$/ ||
                    $3 !~ /^(NO_PASSWORD|REVIEW_INITIAL_PASSWORD_AND_POLICY)$/ ||
                    $2 in states) invalid=1
                states[$2]=$3
            } END {
                if (invalid || !("DBA" in states) || !("PUBLIC" in states)) exit 1
                if (states["DBA"] == "NO_PASSWORD" && states["PUBLIC"] == "NO_PASSWORD") print "DBA, PUBLIC"
                else if (states["DBA"] == "NO_PASSWORD") print "DBA"
                else if (states["PUBLIC"] == "NO_PASSWORD") print "PUBLIC"
            }' < "$evidence_file")"; then
                if [[ -n "$counts" ]]; then
                    result="VULNERABLE"
                    status="취약"
                    evidence="${counts} 비밀번호 미설정"
                    summary="DBA 세션에서 수집한 카탈로그에서 비밀번호가 설정되지 않은 기본 계정을 확인했습니다."
                else
                    summary="기본 계정의 초기 비밀번호 변경 이력과 계정 상태를 확인하세요."
                fi
            else
                summary="D-01의 DBA 및 PUBLIC 카탈로그 증적을 완전하게 다시 수집하세요."
            fi
        elif [[ "$ITEM_ID" == D-18 ]]; then
            if counts="$(awk -F '\t' -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                $1 == "D-18" {
                sub(/\r$/, "", $0)
                if (NF != 3 || $3 !~ /^(-1|0|[1-9][0-9]*)$/ ||
                    ($2 != "PUBLIC_DBA_ROLE" && $2 != "PUBLIC_TABLE_GRANTS") ||
                    ($2 == "PUBLIC_DBA_ROLE" && $3 !~ /^(-1|0|1)$/) ||
                    $2 in values) invalid=1
                values[$2]=$3
            } END {
                if (invalid || !("PUBLIC_DBA_ROLE" in values) ||
                    !("PUBLIC_TABLE_GRANTS" in values)) exit 1
                if ((values["PUBLIC_DBA_ROLE"] == "-1") != (values["PUBLIC_TABLE_GRANTS"] == "-1")) exit 1
                print values["PUBLIC_DBA_ROLE"], values["PUBLIC_TABLE_GRANTS"]
            }' < "$evidence_file")"; then
                read -r observed excess <<< "$counts"
                if [[ "$observed" == -1 ]]; then
                    summary="DBA 이외의 세션에서 수집했습니다. 승인된 DBA 세션에서 전체 권한 증적을 다시 수집하세요."
                elif [[ "$observed" != 0 ]]; then
                    result="VULNERABLE"
                    status="취약"
                    summary="PUBLIC 그룹에 DBA 권한이 부여되어 있습니다."
                elif [[ "$excess" != 0 ]]; then
                    summary="PUBLIC에 부여된 사용자 테이블 및 뷰 권한을 업무 승인 목록과 대조하세요."
                else
                    result="GOOD"
                    status="양호"
                    summary="수집한 카탈로그 증적에서 PUBLIC의 DBA 그룹 권한 및 사용자 테이블 권한이 확인되지 않았습니다."
                fi
                if [[ "$observed" != -1 ]]; then
                    evidence="PUBLIC의 DBA 그룹 포함 ${observed}건, 사용자 테이블 및 뷰 권한 ${excess}건"
                fi
            else
                summary="D-18 조회 결과 두 행을 모두 수집하고 중복 또는 잘못된 값이 있는지 확인하세요."
            fi
        elif [[ -f "$policy_file" && -r "$policy_file" ]]; then
            if counts="$(awk -F '\t' -v item="$ITEM_ID" -v label="$expected_label" -v bom="$bom" '
                FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
                index($0, bom) { invalid=1; next }
                { sub(/\r$/, "", $0) }
                FILENAME == ARGV[1] {
                    if ($0 == "" || NF != 1 || $0 ~ /[[:cntrl:]]/) invalid=1
                    approved["account:" $0]=1
                    next
                }
                $1 == item {
                    if ($2 == "ACCOUNT_COUNT" && $3 != label) {
                        if (NF != 3 || $3 !~ /^[1-9][0-9]*$/ || count_rows++) invalid=1
                        expected=$3+0
                        next
                    }
                    if (NF != 3 || $2 == "" || $3 != label || $2 ~ /[[:cntrl:]]/) {
                        invalid=1
                        next
                    }
                    key="account:" $2
                    if (key in seen) invalid=1
                    seen[key]=1
                    observed++
                    if (!(key in approved)) excess++
                }
                END {
                    if (invalid || (count_rows && observed != expected) || !("account:DBA" in seen) ||
                        (item == "D-02" && !("account:PUBLIC" in seen))) exit 1
                    print observed+0, excess+0, count_rows+0
                }
            ' /dev/fd/3 /dev/fd/4 3< "$policy_file" 4< "$evidence_file")"; then
                read -r observed excess count_rows <<< "$counts"
                evidence="확인한 계정 ${observed}개, 승인 목록에 없는 계정 ${excess}개"
                if (( excess )); then
                    result="VULNERABLE"
                    status="취약"
                    summary="수집한 증적에 승인 목록에 없는 계정이 포함되어 있습니다."
                elif (( ! count_rows )); then
                    summary="전체 계정 건수가 없는 이전 형식의 증적입니다. 최신 수집기로 다시 수집하세요."
                else
                    result="GOOD"
                    status="양호"
                    summary="수집한 계정이 모두 제공된 승인 목록에 포함됩니다."
                fi
            else
                summary="증적 또는 승인 목록 형식을 확인하고 기본 계정이 포함된 전체 조회 결과를 다시 수집하세요."
            fi
        else
            summary="대상 DB에 적용되는 승인 계정 목록을 한 줄에 한 계정씩 제공하세요."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "csql read-only catalog evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-04"
ITEM_NAME="데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용"
GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

diagnose_cubrid_accounts "${CIIP_CUBRID_APPROVED_DBA_ACCOUNTS:-}" REVIEW_DBA_AUTHORIZATION
