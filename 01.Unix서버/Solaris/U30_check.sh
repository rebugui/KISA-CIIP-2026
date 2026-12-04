#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-30
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 중
# @Title       : UMASK 설정 관리
# @Description : UMASK 022 또는 027 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"

unix_umask_candidates() {
    LC_ALL=C awk -v login_defaults="$2" '
        /^[[:space:]]*#/ { next }
        {
            sub(/[[:space:]]+#.*/, "")
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+$/, "")
        }
        login_defaults {
            if ($0 ~ /^UMASK[[:space:]]*=/) {
                sub(/^UMASK[[:space:]]*=[[:space:]]*/, "")
                if ($0 ~ /^[0-7]+$/) print
                else print "unknown"
            }
            next
        }
        /(^|[^[:alnum:]_])umask([^[:alnum:]_]|$)/ {
            found = 1
            if ($0 ~ /^umask[[:space:]]+[0-7]+$/) print $2
            else print "unknown"
        }
        /(^|[[:space:];])(if|for|while|until|case|select|function)([[:space:];]|$)|[{}()]|<<|\\$/ {
            complex = 1
        }
        END { if (found && complex) print "unknown" }
    ' "$1"
}



ITEM_ID="U-30"
ITEM_NAME="UMASK 설정 관리"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="잘못 설정된 UMASK 값으로 인해 신규 파일에 대한 권한이 과도하게 부여되는 것을 방지하기 위함"
GUIDELINE_THREAT="잘못 설정된 UMASK로 인해 파일 및 디렉터리 생성 시 과도한 권한이 부여되어 무단 액세스 및 데이터 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="UMASK 값이 022 이상으로 설정된 경우"
GUIDELINE_CRITERIA_BAD="UMASK 값이 022 미만으로 설정된 경우"
GUIDELINE_REMEDIATION="설정 파일에 UMASK 값을 022로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local newline=$'\n'

    # 진단 로직 구현
    # UMASK 022 또는 027 확인

    local is_secure=false
    local umask_details=""
    local config_files_checked=0

    # Capture raw grep output for all umask settings
    local umask_grep=$(grep -h 'umask' /etc/profile /etc/.login /etc/default/login /root/.bashrc 2>/dev/null | grep -v "^[[:space:]]*#" || echo "No umask settings found")
    command_result="[Command: grep -h 'umask' /etc/profile /etc/.login /etc/default/login /root/.bashrc]${newline}${umask_grep}"

    # UMASK 설정 확인 대상 파일 목록 (Solaris: /etc/default/login 추가됨)
    local umask_files=(
        "/etc/profile"
        "/etc/.login"
        "/etc/default/login"
        "/root/.bashrc"
        "/root/.profile"
    )

    local safe=0 weak=0 invalid=0 candidates value actual_file login_defaults

    for umask_file in "${umask_files[@]}"; do
        for actual_file in $umask_file; do
            [[ -f "$actual_file" || -L "$actual_file" ]] || continue
            config_files_checked=$((config_files_checked + 1))
            login_defaults=0
            [[ "$actual_file" == */default/login ]] && login_defaults=1
            if [[ ! -f "$actual_file" ]] ||
               ! candidates="$(unix_umask_candidates "$actual_file" "$login_defaults" 2>/dev/null)"; then
                invalid=$((invalid + 1))
                continue
            fi
            [[ -n "$candidates" ]] || continue
            while IFS= read -r value; do
                if [[ ! "$value" =~ ^[0-7]{1,4}$ ]] || (( 8#$value > 0777 )); then
                    invalid=$((invalid + 1))
                elif (( (8#$value & 0022) == 0022 )); then
                    safe=$((safe + 1))
                else
                    weak=$((weak + 1))
                fi
            done <<< "$candidates"
        done
    done

    command_executed="awk (startup files and login defaults)"
    command_result="설정 파일 ${config_files_checked}개, 그룹·기타 쓰기 차단 ${safe}건, 미차단 ${weak}건, 해석 불가 ${invalid}건"
    if (( invalid == 0 && weak > 0 && safe == 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 UMASK 설정에서 그룹 또는 기타 사용자의 쓰기 권한을 차단하지 않습니다."
    elif (( invalid == 0 && safe > 0 && weak == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 UMASK 설정이 그룹과 기타 사용자의 쓰기 권한을 차단합니다."
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="설정 누락, 상충 또는 해석 불가로 실제 로그인 세션의 UMASK를 확인해야 합니다."
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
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
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
