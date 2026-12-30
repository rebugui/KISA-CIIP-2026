#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-05
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : root 이외의 UID가 '0' 금지
# @Description : UID 0인 계정이 root만 있는지 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-05"
ITEM_NAME="root 이외의 UID가 '0' 금지"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="root 계정과 동일한 UID가 존재하는지 점검하여 root 권한이 일반 사용자 계정이나 비인가자의 접근 위협에 안전하게 보호되고 있는지 확인하기 위함"
GUIDELINE_THREAT="root 계정과 동일한 UID가 설정되어 있는 일반 사용자 계정도 root 권한을 부여받아 관리자가 실행할 수 있는 모든 작업이 가능한 위험이 존재함(서비스 시작, 중지, 재부팅, root 권한 파일 편집 등) root 계정과 동일한 UID를 사용하므로 사용자 감사 추적 시 어려움 발생 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="root 계정과 동일한 UID를 갖는 계정이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="root 계정과 동일한 UID를 갖는 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="UID가 0으로 설정된 계정을 0 이외의 중복되지 않은 UID로 변경 또는 불필요한 계정인 경우 제거하도록 설정 (사용 중인 계정인 경우 명령어를 통한 조치가 적용되지 않을 수 있으므로 /etc/passwd 파일을 통해 변경)"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="/etc/passwd의 UID 0 계정을 확인할 수 없습니다."
    local command_result="- UID 0 계정 집계: 확인 불가 (조회 실패 또는 결과 형식 오류)" counts
    local command_executed=""
    command_none "/etc/passwd를 읽을 수 없고 외부 계정 조회도 실행되지 않음"

    if counts="$(awk -F: '
        # NIS 계정을 끌어오는 + - 행은 로컬 계정이 아니다. 외부 계정은 ciip_account_gate가 다룬다.
        $1 ~ /^[+-]/ { next }
        NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ { malformed++; next }
        $3 ~ /^0+$/ && $1 == "root" { root++; next }
        $3 ~ /^0+$/ { names[++other]=$1 }
        END {
            printf "%d:%d:%d", root, other, malformed
            for (i=1; i<=other; i++) printf "\n%s", names[i]
        }
    ' <(ciip_account_list passwd /etc/passwd) 2>/dev/null)" &&
       [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local roots="${BASH_REMATCH[1]}" other="${BASH_REMATCH[2]}" malformed="${BASH_REMATCH[3]}"
        command_result="- UID 0인 root 레코드: ${roots}건"$'\n'"- UID 0인 root 외 레코드: ${other}건"
        if (( other > 0 )); then
            local account display
            while IFS= read -r account; do
                ciip_display_name display "$account"
                command_result+=$'\n'"  - $display"
            done <<< "${counts#*$'\n'}"
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="root 외 로컬 UID 0 계정이 있습니다."
        elif (( roots == 1 && malformed == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="/etc/passwd에서 UID 0은 root 계정에만 부여되어 있습니다."
        else
            inspection_summary="/etc/passwd의 형식 오류 또는 root 레코드 수를 확인하세요."
        fi
        command_result+=$'\n'"- 계정 형식 오류: ${malformed}건"
    fi

    # 결과 저장
    ciip_account_gate passwd
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    verify_result_saved "${ITEM_ID}"

    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"
    return 0
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
