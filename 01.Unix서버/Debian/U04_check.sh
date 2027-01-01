#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-29
# ============================================================================
# [점검 항목 상세]
# @ID          : U-04
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 비밀번호 파일 보호
# @Description : /etc/passwd 비밀번호 필드가 'x'인지 확인 (쉐도우 비밀번호)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/linux_password_algorithms.sh"

ITEM_ID="U-04"
ITEM_NAME="비밀번호 파일 보호"
SEVERITY="상"

# 가이드라인 정보 (Spaces added for readability)
GUIDELINE_PURPOSE="일부 오래된 시스템의 경우 /etc/passwd 파일에 비밀번호가 평문으로 저장되므로 사용자 계정 비밀번호가 암호화되어 저장되어 있는지 점검하여 비인가자의 비밀번호 파일 접근 시에도 사용자 계정 비밀번호가 안전하게 관리되고 있는지 확인하기 위함"
GUIDELINE_THREAT="사용자 계정 비밀번호가 저장된 파일이 유출 또는 탈취 시 평문으로 저장된 비밀번호 정보가 노출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="쉐도우 비밀번호를 사용하거나, 비밀번호를 암호화하여 저장하는 경우"
GUIDELINE_CRITERIA_BAD="쉐도우 비밀번호를 사용하지 않고, 비밀번호를 암호화하여 저장하지 않는 경우"
GUIDELINE_REMEDIATION="비밀번호 암호화 저장·관리 설정"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="/etc/passwd의 비밀번호 필드 상태를 확인할 수 없습니다."
    local command_result="- /etc/passwd 비밀번호 필드: 확인 불가 (파일 조회 또는 분류 실패)"
    local counts row display empty_rows="" exposed_rows="" malformed_rows=""
    local split_rows="" direct_rows="" unknown_rows="" shadow_state storage
    local split_count=0 direct_count=0 unknown_count=0 locked_count=0

    if counts="$(command_exec LC_ALL=C awk -F: "$linux_safe_hash_awk"'
        function direct_hash(value,    parts, n) {
            n = split(value, parts, /[$]/)
            if (safe_hash(value)) return parts[n-1] ~ /^[.\/0-9A-Za-z]+$/
            if (parts[1] != "" || n != 4) return 0
            if (parts[2] == "1")
                return valid_salt(parts[3], 8) && parts[3] ~ /^[.\/0-9A-Za-z]+$/ && valid_digest(parts[4], 22)
            return parts[2] ~ /^2[aby]$/ && parts[3] ~ /^(0[4-9]|[12][0-9]|3[01])$/ && valid_digest(parts[4], 53)
        }
        NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ {
            print "M" NR "행" (NF == 7 && $1 != "" ? " " $1 : "")
            malformed++; next
        }
        { total++ }
        $2 == "" { print "E" $1; empty++; next }
        $2 == "x" { print "S" $1; next }
        $2 == "*" || $2 == "!" || $2 == "!!" { print "L" $1; next }
        {
            value=$2
            locked=sub(/^[!*]+/, "", value)
            if (direct_hash(value)) print (locked ? "K" : "D") $1
            # 전통 crypt의 13자 표기는 같은 문자로 된 평문과 구별할 수 없다.
            else if (locked || value ~ /^[$_]/ ||
                     (length(value) == 13 && value ~ /^[.\/0-9A-Za-z]+$/)) print "U" $1
            else { print "X" $1; exposed++ }
        }
        END { printf "%d:%d:%d:%d", total, empty, exposed, malformed }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "${counts##*$'\n'}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local total="${BASH_REMATCH[1]}" empty="${BASH_REMATCH[2]}"
        local exposed="${BASH_REMATCH[3]}" malformed="${BASH_REMATCH[4]}"
        while IFS= read -r row; do
            ciip_display_name display "${row:1}"
            case "$row" in
                E*) empty_rows+=$'\n'"  - $display" ;;
                X*) exposed_rows+=$'\n'"  - $display" ;;
                M*) malformed_rows+=$'\n'"  - /etc/passwd:$display" ;;
                S*) split_rows+=$'\n'"  - $display"; split_count=$((split_count+1)) ;;
                L*) locked_count=$((locked_count+1)) ;;
                D*|K*)
                    [[ "$row" != K* ]] || display+=" (잠금)"
                    direct_rows+=$'\n'"  - $display"; direct_count=$((direct_count+1)) ;;
                U*) unknown_rows+=$'\n'"  - $display"; unknown_count=$((unknown_count+1)) ;;
            esac
        done <<< "$counts"
        if [[ -f /etc/shadow ]]; then shadow_state="일반 파일 존재"
        elif [[ -x /etc && ! -e /etc/shadow && ! -L /etc/shadow ]]; then shadow_state="파일 없음"
        else shadow_state="일반 파일 확인 불가"; fi
        command_result="- /etc/passwd 계정 레코드: ${total}개"$'\n'"- /etc/passwd 빈 비밀번호 필드: ${empty}개$empty_rows"
        command_result+=$'\n'"- 보호 표식·해시 외 값: ${exposed}개$exposed_rows"$'\n'"- 형식 오류: ${malformed}개$malformed_rows"
        command_result+=$'\n'"- 분리 저장 참조(x): ${split_count}개$split_rows"
        command_result+=$'\n'"- 해시 직접 저장: ${direct_count}개$direct_rows"
        command_result+=$'\n'"- 잠금 표식만 있는 계정: ${locked_count}개"
        command_result+=$'\n'"- 저장 형식 확인 필요: ${unknown_count}개$unknown_rows"
        command_result+=$'\n'"- /etc/shadow: $shadow_state"
        storage="분리 저장 참조 ${split_count}개, 해시 직접 저장 ${direct_count}개, 잠금 표식 ${locked_count}개"
        if (( empty || exposed )) || { (( split_count )) && [[ "$shadow_state" == "파일 없음" ]]; }; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="$storage."
            if (( empty || exposed )); then inspection_summary+=" 빈 필드 또는 보호되지 않은 값이 있습니다."; fi
            if (( split_count )) && [[ "$shadow_state" == "파일 없음" ]]; then
                inspection_summary+=" 분리 저장을 참조하지만 /etc/shadow가 없습니다."
            fi
        elif (( !total || malformed || unknown_count )); then
            inspection_summary="$storage. 계정 레코드와 비밀번호 저장 형식을 확인하세요."
        elif (( split_count )) && [[ "$shadow_state" != "일반 파일 존재" ]]; then
            inspection_summary="$storage. /etc/shadow 파일을 확인할 수 없습니다."
        else
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="$storage."
        fi
    fi

    source "$SCRIPT_DIR/lib/shadow_empty.sh"
    check_empty_shadow /etc/passwd /etc/shadow

    # 결과 저장 (통합형 인자 사용)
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

    # 결과 저장 확인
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
