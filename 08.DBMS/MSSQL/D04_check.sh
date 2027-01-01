#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : D-04
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용
# @Description : 관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하였는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1


diagnose_dbms_account_inventory() {
    local evidence_file="$1" policy_file="$2" counts observed excess public_grants casing review_roles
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
    if [[ ! -f "$policy_file" || ! -r "$policy_file" ]]; then
        policy_input=/dev/null
        policy_available=0
    fi
    anchor="${3-$anchor}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="같은 대상 DB의 전체 ${label} 조회 증적과 승인 목록을 지정하세요."

    if [[ -f "$evidence_file" && -r "$evidence_file" &&
          ( "$policy_available" == 0 || ( -f "$policy_input" && -r "$policy_input" ) ) ]]; then
        if (( policy_available )); then dbms_submission "$policy_input"; fi
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" CIIP_PREFIX="CIIP:${evidence_id}:" CIIP_FIELD="$field" \
            CIIP_EMPTY="$allow_empty" CIIP_POLICY="$policy_available" CIIP_BOM=$'\xef\xbb\xbf' awk '
            BEGIN {
                anchor=ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"]; prefix=ENVIRON["CIIP_PREFIX"]
                field=ENVIRON["CIIP_FIELD"]; allow_empty=ENVIRON["CIIP_EMPTY"]+0
                policy_available=ENVIRON["CIIP_POLICY"]+0; bom=ENVIRON["CIIP_BOM"]
            }
            function invalid_value(value) {
                return value == "" || value ~ /[[:cntrl:]]/ ||
                    (field == "GRANT" && value !~ /^[^|]+\|(BUILTIN|(SYSTEM|ROLE):[^|]+)$/)
            }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            { sub(/\r$/, "") }
            FILENAME == ARGV[1] {
                if (index($0, bom) || invalid_value($0)) invalid_policy=1
                policy_rows++
                approved["account:" $0]=1
                folded["account:" tolower($0)]=1
                next
            }
            {
                if (index($0, bom)) invalid=1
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
                } else if (policy_available && !(key in approved) && (tolower(key) in folded)) {
                    review[observed]="대소문자 대조 필요"
                    casing++
                } else if (policy_available && !(key in approved) &&
                           $0 ~ /[|]ROLE:(serveradmin|setupadmin|processadmin|diskadmin|dbcreator|bulkadmin)$/) {
                    review[observed]="추가 검토 고정 서버 역할"
                    review_roles++
                } else if ((policy_available && !(key in approved)) || (anchor == "" && $0 == "PUBLIC")) {
                    excess++
                }
                next
            }
            { invalid=1 }
            END {
                if (invalid || count_seen != 1 || inventory_size != observed) exit 1
                required_count=split(anchor, required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in seen)) exit 1
                }
                if (invalid_policy || (policy_available && !policy_rows)) {
                    print "- SQL 조회 결과: " (observed+0) "건 수신\n- 승인 목록: 형식 오류"
                    exit 1
                }
                print observed+0, excess+0, public_grants+0, casing+0, review_roles+0
                for (i=1; i<=observed; i++) {
                    key="account:" names[i]
                    state=(!policy_available ? "승인 미확인" : (key in approved ? "승인" : "승인 목록 불일치"))
                    if (i in review) state=review[i]
                    print "- " state ": " names[i]
                }
            }
        ' /dev/fd/3 /dev/fd/4 3< "$policy_input" 4< "$evidence_file")"; then
            read -r observed excess public_grants casing review_roles <<< "$counts"
            evidence="- 확인한 ${label}: ${observed}건"$'\n'"- 승인 목록에 없는 항목: ${excess}건"
            if (( ! policy_available )); then
                evidence="- 확인한 ${label}: ${observed}건"$'\n- 기관 승인 목록: 미제공'
                summary="조회한 ${label} 기록과 대조할 기관 승인 목록을 지정하세요."
            elif (( public_grants )); then
                result="VULNERABLE"
                status="취약"
                evidence="- 확인한 ${label}: ${observed}건"$'\n'"- PUBLIC 재부여 권한: ${public_grants}건"
                if (( policy_available )); then
                    evidence+=$'\n'"- 승인 목록에 없는 항목: ${excess}건"
                fi
                summary="카탈로그 조회 결과에서 PUBLIC의 객체 권한 재부여를 확인했습니다."
            elif (( excess )); then
                result="VULNERABLE"
                status="취약"
                summary="카탈로그 조회 결과에 승인 목록에 없는 ${label} 기록이 있습니다."
            elif (( casing || review_roles )); then
                evidence+=$'\n'"- 대소문자만 다른 항목: ${casing}건"$'\n'"- 추가 검토 고정 서버 역할: ${review_roles}건"
                summary="승인 목록과 대소문자만 다른 이름 또는 sysadmin 이외의 고정 서버 역할을 확인하세요. 서버 데이터 정렬과 실제 권한 범위를 기관 정책에 대조하세요."
            else
                result="GOOD"
                status="양호"
                if (( observed )); then
                    summary="조회한 ${label} 기록이 모두 승인 목록에 포함됩니다."
                else
                    summary="전체 조회에서 점검 대상 ${label} 기록이 확인되지 않았습니다."
                fi
            fi
            if (( observed )); then
                local line display
                while IFS= read -r line; do
                    ciip_display_name display "$line"
                    evidence+=$'\n'"$display"
                done <<< "${counts#*$'\n'}"
            fi
        else
            if [[ "$counts" == "- SQL 조회 결과: "* ]]; then evidence="$counts"; fi
            summary="증적의 전체 건수, 조회 행과 승인 목록 형식을 확인하세요."
        fi
    fi

    mssql_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}


ITEM_ID="D-04"
ITEM_NAME="데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1 BEGIN
        WITH seeds AS (
            SELECT m.member_principal_id AS id, CAST(CONCAT('ROLE:', r.name) AS nvarchar(160)) AS kind
            FROM sys.server_role_members m
            JOIN sys.server_principals r ON r.principal_id = m.role_principal_id
            WHERE r.type = 'R' AND r.is_fixed_role = 1
              AND r.name IN ('sysadmin','securityadmin','serveradmin','setupadmin',
                             'processadmin','diskadmin','dbcreator','bulkadmin')
            UNION
            SELECT grantee_principal_id, CAST('SYSTEM:CONTROL SERVER' AS nvarchar(160))
            FROM sys.server_permissions
            WHERE class = 100 AND permission_name = 'CONTROL SERVER' AND state IN ('G', 'W')
        ), members AS (
            SELECT id, kind FROM seeds
            UNION ALL
            SELECT m.member_principal_id, parent.kind FROM sys.server_role_members m
            JOIN members parent ON parent.id = m.role_principal_id
        ), grants AS (
            SELECT DISTINCT p.name, m.kind FROM members m
            JOIN sys.server_principals p ON p.principal_id = m.id
        )
        SELECT CONCAT('CIIP:D04:COUNT:', COUNT(*), ':END') FROM grants
        UNION ALL
        SELECT CONCAT('CIIP:D04:GRANT:', name, '|', kind, ':END') FROM grants
        WHERE name NOT LIKE '%' + CHAR(10) + '%' AND name NOT LIKE '%' + CHAR(13) + '%';
    END;
SQL
}

diagnose() (
    local approval="${CIIP_MSSQL_APPROVED_ADMIN_GRANTS:-}" snapshot
    if snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if query_mssql_catalog "$(mssql_item_sql)" > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" ""
            return
        fi
    fi
    diagnose_dbms_account_inventory "" "$approval" ""
)

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
