#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-26
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
# @Description : 감사 로깅 활성화로 보안 이벤트 추적 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_audit_policy_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH enabled AS (
    SELECT DISTINCT p.policy_name, p.audit_option, e.success, e.failure
    FROM SYS.AUDIT_UNIFIED_POLICIES p
    JOIN SYS.AUDIT_UNIFIED_ENABLED_POLICIES e ON e.policy_name = p.policy_name
    WHERE e.enabled_option = 'BY USER' AND e.entity_name = 'ALL USERS'
      AND NVL(p.audit_condition, 'NONE') = 'NONE'
      AND NVL(p.object_schema, 'NONE') = 'NONE' AND NVL(p.object_name, 'NONE') = 'NONE'
      AND NOT EXISTS (
          SELECT 1 FROM SYS.AUDIT_UNIFIED_ENABLED_POLICIES x
          WHERE x.policy_name = e.policy_name AND x.enabled_option = 'EXCEPT USER'
      )
), scoped AS (
    SELECT DISTINCT p.policy_name, p.audit_option, e.success, e.failure
    FROM SYS.AUDIT_UNIFIED_POLICIES p
    JOIN SYS.AUDIT_UNIFIED_ENABLED_POLICIES e ON e.policy_name = p.policy_name
    WHERE e.enabled_option <> 'EXCEPT USER'
      AND NVL(p.audit_condition, 'NONE') = 'NONE'
      AND (e.entity_name <> 'ALL USERS' OR NVL(p.object_name, 'NONE') <> 'NONE')
)
SELECT 'CIIP:D26:MODE:' || COUNT(*) || ':END'
FROM SYS.V_$OPTION WHERE parameter = 'Unified Auditing' AND value = 'TRUE'
UNION ALL
SELECT 'CIIP:D26:COUNT:' || COUNT(*) || ':END' FROM enabled
UNION ALL
SELECT 'CIIP:D26:RULE:' || policy_name || '|' || audit_option || '|' || success || '|' || failure || ':END'
FROM enabled
UNION ALL
SELECT 'CIIP:D26:SCOPED:' || policy_name || '|' || audit_option || '|' || success || '|' || failure || ':END'
FROM scoped;
ORACLE_SQL
}

# 12.1 names the enablement columns ENABLED_OPT and USER_NAME.
query_audit_policy_inventory_121() {
    query_audit_policy_inventory | sed -e "s/enabled_option = 'BY USER'/enabled_opt = 'BY'/" \
        -e "s/enabled_option = 'EXCEPT USER'/enabled_opt = 'EXCEPT'/" \
        -e "s/enabled_option <> 'EXCEPT USER'/enabled_opt <> 'EXCEPT'/" \
        -e 's/entity_name/user_name/g'
}

# Kept apart from the rule rows: submitted evidence and its parser stay unchanged.
query_audit_trail() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 200
SELECT 'CIIP:D26TRAIL:' || i.version || '|' || UPPER(p.value) || ':END'
FROM SYS.V_$INSTANCE i, SYS.V_$PARAMETER p WHERE p.name = 'audit_trail';
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-26
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_audit_policy_inventory
    exit 0
fi

ITEM_ID="D-26"
ITEM_NAME="데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="데이터, 로그, 응용 프로그램에 대한 감사 기록 정책을 수립하고 적용하여 데이터베이스에 문제 발생 시 원활하게 대응하기 위함"
GUIDELINE_THREAT="감사 기록 정책이 설정되어 있지 않을 경우, 데이터베이스에 문제 발생 시 원인을 규명할 수 있는 자료가 존재하지 않아 이에 대한 대처 및 개선 방안 수립이 어려워 장기적으로 심각한 보안 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="DBMS에 대한 감사 로그 저장 정책 수립, 적용"

# Shown only. The counted rules leave out conditional policies and policies with exceptions,
# so zero does not prove that nothing is audited.
oracle_audit_policy_state() {
    tr -d '\r' <<< "$1" | awk '
        /^CIIP:D26:MODE:[01]:END$/ { modes++; mode=substr($0,15,1) }
        /^CIIP:D26:COUNT:[0-9]+:END$/ { split($0,part,":"); counts++; count=part[4] }
        /^CIIP:D26:SCOPED:/ { scoped++ }
        END {
            if (modes!=1 || counts!=1) { print "- 통합 감사 정책: 조회하지 못함"; exit }
            print "- 통합 감사 전용 모드: " (mode+0 ? "사용" : "사용 안 함")
            print "- 전체 사용자에게 조건 없이 적용된 통합 감사 규칙: " count "건"
            print "- 특정 사용자·객체에 적용된 통합 감사 규칙: " scoped+0 "건"
            print "- 통합 감사 규칙 수에서 제외: 조건이 있거나 예외 사용자가 있는 정책"
        }'
}

diagnose() {
    local baseline="${CIIP_ORACLE_REQUIRED_AUDIT_RULES:-}" output="" counts required missing
    local result="MANUAL" status="수동진단" evidence="- 통합 감사 정책 대조: 확인 불가"
    local summary="기관의 감사 규칙 목록과 접근·변경·삭제 감사 정책을 확인하세요."

    if [[ -f "$baseline" && -r "$baseline" ]] &&
       output="$(run_oracle_sql query_audit_policy_inventory || run_oracle_sql query_audit_policy_inventory_121)"; then
        dbms_submission "$baseline"
        if counts="$(CIIP_BOM=$'\xef\xbb\xbf' awk '
            BEGIN { prefix="CIIP:D26:"; bom=ENVIRON["CIIP_BOM"] }
            FILENAME == ARGV[1] {
                if (FNR == 1 && index($0, bom) == 1) $0=substr($0, length(bom)+1)
                sub(/\r$/, "")
                if ($0 !~ /^[[:alnum:]_$# ]+\|[[:alnum:]_$# ]+\|(YES|NO)\|(YES|NO)$/ ||
                    $0 ~ /\|NO\|NO$/ || $0 in needed) invalid=1
                needed[$0]=1
                ordered[++n]=$0
                next
            }
            index($0, prefix) == 1 {
                row=substr($0, length(prefix)+1)
                if (row ~ /^MODE:[01]:END$/) { mode_count++; mode=substr(row,6,1) }
                else if (row ~ /^COUNT:[0-9]+:END$/) { count++; expected=substr(row,7)+0 }
                else if (row ~ /^RULE:.*:END$/) {
                    rule=substr(row,6,length(row)-9)
                    if (rule in active || split(rule, fields, "[|]") != 4 ||
                        fields[1] == "" || fields[2] == "" || fields[3] !~ /^(YES|NO)$/ ||
                        fields[4] !~ /^(YES|NO)$/ || (fields[3] == "NO" && fields[4] == "NO")) {
                        invalid=1
                        next
                    }
                    active[rule]=1
                    key=fields[1] SUBSEP fields[2]
                    if (fields[3] == "YES") success[key]=1
                    if (fields[4] == "YES") failure[key]=1
                    observed++
                } else if (row ~ /^SCOPED:.*:END$/) {
                    if (split(substr(row,8,length(row)-11), fields, "[|]") != 4) { invalid=1; next }
                    narrow[fields[1] SUBSEP fields[2]]=1
                } else invalid=1
            }
            END {
                if (invalid || count != 1 || mode_count != 1 || observed+0 != expected) exit 1
                for (i=1; i<=n; i++) {
                    rule=ordered[i]
                    required++
                    split(rule, fields, "[|]")
                    key=fields[1] SUBSEP fields[2]
                    if ((fields[3] == "YES" && !(key in success)) ||
                        (fields[4] == "YES" && !(key in failure))) {
                        missing_rules[++missing]=rule
                        if (key in narrow) review++
                    }
                }
                if (!required) exit 1
                # Mixed mode (MODE 0) may satisfy a rule through traditional auditing.
                if (missing && (mode != 1 || review == missing)) exit 1
                print required, missing+0
                for (i=1; i<=missing; i++) print "- 불일치 감사 규칙: " missing_rules[i]
            }
        ' /dev/fd/3 /dev/fd/4 3< "$baseline" 4<<< "$output")"; then
            read -r required missing <<< "$counts"
            evidence="- 기관 필수 통합 감사 규칙: ${required}개"$'\n'"- 일치하지 않는 규칙: ${missing}개"
            if (( missing )); then
                evidence+=$'\n'"${counts#*$'\n'}"
                result="VULNERABLE" status="취약"
                summary="기관이 지정한 통합 감사 규칙 일부가 전체 사용자에게 적용되지 않습니다."
            else
                result="GOOD" status="양호"
                summary="기관이 지정한 통합 감사 규칙이 전체 사용자에게 적용됩니다. 실제 기록과 보관 정책은 별도로 확인하세요."
            fi
        else
            summary="통합 감사 모드(혼합 모드면 전통 감사 설정), 객체·특정 사용자 단위 정책, 필수 규칙 목록 형식과 전체 카탈로그 조회 결과를 확인하세요."
        fi
    fi
    # Before 12c there is no unified auditing, so audit_trail=NONE means no audit records
    # are stored. From 12c unified policies record regardless of audit_trail.
    local trail
    if [[ "$result" == MANUAL ]] && trail="$(run_oracle_live_sql query_audit_trail)" &&
       trail="$(tr -d ' \t\r' <<< "$trail" | grep '^CIIP:D26TRAIL:')"; then
        if [[ "$trail" =~ ^CIIP:D26TRAIL:(9|10|11)\.[0-9.]+\|(NONE|FALSE):END$ ]]; then
            result="VULNERABLE" status="취약"
            evidence="- Oracle 주 버전: ${BASH_REMATCH[1]}"$'\n'"- audit_trail: ${BASH_REMATCH[2]}"
            summary="audit_trail 설정으로 데이터베이스 감사 기록 저장이 꺼져 있습니다."
        elif [[ "$trail" =~ ^CIIP:D26TRAIL:([0-9]+)\.[0-9.]+\|([A-Z,_]+):END$ ]]; then
            evidence+=$'\n'"- Oracle 주 버전: ${BASH_REMATCH[1]}"$'\n'"- audit_trail: ${BASH_REMATCH[2]}"
            if (( 10#${BASH_REMATCH[1]} >= 12 )); then
                [[ -n "$output" ]] ||
                    output="$(run_oracle_sql query_audit_policy_inventory || run_oracle_sql query_audit_policy_inventory_121)" || output=""
                evidence+=$'\n'"$(oracle_audit_policy_state "$output")"
            fi
        fi
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
