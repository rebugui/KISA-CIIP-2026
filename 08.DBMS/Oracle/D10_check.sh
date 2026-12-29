#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-10
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 원격에서 DB 서버로의 접속 제한
# @Description : Oracle 리스너 원격 접속 제한 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

ITEM_ID="D-10"
ITEM_NAME="원격에서 DB 서버로의 접속 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

oracle_require_local_host

diagnose() {
    local listener="${CIIP_ORACLE_LISTENER:-LISTENER}"
    local output endpoints
    local result="MANUAL" status="수동진단" evidence="- 리스너 접속 주소: 확인 불가"
    local summary="지정한 Oracle 리스너의 실행 중인 접속 주소를 확인하세요."

    if [[ "$listener" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] &&
        output="$(oracle_listener_status "$listener" 2>/dev/null)"; then
        if endpoints="$(awk '
            /^Listening Endpoints Summary[.]*[[:space:]]*$/ { sections++; active=1; next }
            /^Services Summary[.]*[[:space:]]*$/ || /^The listener supports no services/ {
                if (active) closed++
                active=0
                next
            }
            !active || /^[[:space:]]*$/ { next }
            {
                line=tolower($0)
                total++
                rest=$0
                before=found
                while (match(tolower(rest), /\(host=[^()]+\)\(port=[0-9]+\)|\(protocol=ipc\)/)) {
                    part=substr(rest,RSTART,RLENGTH)
                    addresses[++found]=(tolower(part)=="(protocol=ipc)" ? "IPC" : part)
                    rest=substr(rest,RSTART+RLENGTH)
                }
                if (before==found) unknown++
                if (line ~ /^[[:space:]]*\(description=\(address=\(protocol=ipc\)\(key=[^()]+\)\)\)[[:space:]]*$/ ||
                    line ~ /^[[:space:]]*\(description=\(address=\(protocol=tcps?\)\(host=(127[.]0[.]0[.]1|::1)\)\(port=[0-9]+\)\)\)[[:space:]]*$/) local_count++
            }
            END {
                if (sections != 1 || closed != 1 || !total) exit 1
                print total, local_count+0, found+0, unknown+0
                for (i=1; i<=found; i++) print addresses[i]
            }
        ' <<< "$output")"; then
            local total local_count found unknown address display
            read -r total local_count found unknown <<< "$endpoints"
            evidence="- 리스너: ${listener}"$'\n'"- 접속 주소: ${found}개"$'\n'"- 판정 대상: ${total}행 (루프백 또는 IPC로 확인: ${local_count}행)"
            if (( unknown )); then
                evidence+=$'\n'"- 주소 형식 확인 필요: ${unknown}행"
            fi
            while (( found )) && IFS= read -r address; do
                ciip_display_name display "$address"
                evidence+=$'\n'"- 리스너 주소: $display"
            done <<< "${endpoints#*$'\n'}"
            if (( total == local_count )); then
                result="GOOD" status="양호"
                summary="지정한 Oracle 리스너가 루프백 또는 로컬 IPC에서만 접속을 수신합니다."
            else
                summary="루프백 또는 IPC로 확정할 수 없는 접속 주소가 있습니다. 허용 IP 정책과 실제 접속 제한을 대조하세요."
            fi
        fi
    fi
    if ! command -v lsnrctl >/dev/null 2>&1; then evidence+=$'\n- lsnrctl: 명령 없음'; fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
