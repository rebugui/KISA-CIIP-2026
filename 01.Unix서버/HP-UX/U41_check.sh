#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-41
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : 불필요한 automountd 제거
# @Description : automount 비활성화 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_automount() {
    local platform="$1" nfsconf="$2" mount_table="$3"
    shift 3
    local state result map active=0 configured=0 unknown=0 maps=0 off=false
    local details="" display
    if result=$(count_unix_daemons 'automount|automountd|amd' details) && [[ "${result%%$'\n'*}" =~ ^[0-9]+$ ]]; then
        active="${result%%$'\n'*}"
        details="${result#"$active"}"
    else
        unknown=$((unknown + 1))
    fi

    case "$platform" in
        AIX)
            if state=$(command_exec LC_ALL=C lssrc -s automountd 2>/dev/null | awk '
                $1 == "automountd" && $NF == "active" { active=1 }
                $1 == "automountd" && $NF == "inoperative" { inactive=1 }
                END { if (active) print "active"; else if (inactive) print "inactive" }
            '); then
                case "$state" in
                    active) active=$((active + 1)); details+=$'\n- SRC: automountd active' ;;
                    inactive) off=true ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
        HP-UX)
            if state=$(read_unix_startup_switch "$nfsconf" AUTOMOUNT); then
                ciip_display_name display "$nfsconf"
                details+=$'\n'"- $display: AUTOMOUNT=${state:-미선언}"
                case "$state" in
                    enabled) configured=$((configured + 1)) ;;
                    disabled) off=true ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            if state=$(read_unix_startup_switch "$nfsconf" AUTOFS); then
                ciip_display_name display "$nfsconf"
                details+=$'\n'"- $display: AUTOFS=${state:-미선언}"
                case "$state" in
                    enabled) configured=$((configured + 1)) ;;
                    unknown) unknown=$((unknown + 1)) ;;
                esac
            fi
            ;;
        Solaris)
            if state=$(command_exec LC_ALL=C svcs -H -o state svc:/system/filesystem/autofs:default 2>/dev/null); then
                details+=$'\n'"- SMF: svc:/system/filesystem/autofs:default $state"
                case "$state" in
                    online|degraded) active=$((active + 1)) ;;
                    disabled) off=true ;;
                    offline|maintenance) configured=$((configured + 1)) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    if [[ -e "$mount_table" || -L "$mount_table" ]]; then
        if [[ -f "$mount_table" ]] &&
           result=$(command_exec awk -v platform="$platform" '
               { sub(/#.*/, "") }
               (platform == "AIX" && /^[[:space:]]*vfs[[:space:]]*=[[:space:]]*autofs[[:space:]]*$/) ||
               (platform == "HP-UX" && $3 == "autofs") ||
               (platform == "Solaris" && $4 == "autofs") { lines=lines (n++ ? ", " : "") NR }
               END { print (n+0) ":" lines }
           ' "$mount_table" 2>/dev/null) && [[ "${result%%:*}" =~ ^[0-9]+$ ]]; then
            configured=$((configured + ${result%%:*}))
            if [[ "$result" != 0:* ]]; then
                ciip_display_name display "$mount_table"
                details+=$'\n'"- autofs 설정: $display (행 ${result#*:})"
            fi
        else
            unknown=$((unknown + 1))
        fi
    fi

    for map in "$@"; do
        [[ -e "$map" || -L "$map" ]] || continue
        if [[ -f "$map" ]] &&
           result=$(command_exec awk '
               !/^[[:space:]]*([#]|$)/ { lines=lines (n++ ? ", " : "") NR }
               END { print (n+0) ":" lines }
           ' "$map" 2>/dev/null) && [[ "${result%%:*}" =~ ^[0-9]+$ ]]; then
            maps=$((maps + ${result%%:*}))
            if [[ "$result" != 0:* ]]; then
                ciip_display_name display "$map"
                details+=$'\n'"- 마스터 맵: $display (행 ${result#*:})"
            fi
        else
            unknown=$((unknown + 1))
        fi
    done
    [[ "$off" == true ]] || configured=$((configured + maps))

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="자동 마운트 설정과 실제 서비스 상태를 대조하세요."
    printf -v command_result -- '- 자동 마운트 실행 근거: %s건\n- 설정 근거: %s건\n- 마스터 맵 행: %s건\n- 확인 불가: %s건' "$active" "$configured" "$maps" "$unknown"
    command_result+="$details"
    if (( active > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="자동 마운트 데몬이 실행 중입니다."
    elif (( configured == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 자동 마운트 데몬 실행이나 마스터 맵 설정을 찾지 못했습니다."
    fi
}





ITEM_ID="U-41"
ITEM_NAME="불필요한 automountd 제거"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="로컬 공격자가 automountd 데몬에 RPC(Remote Procedure Call)를 보낼 수 있는 취약점이 존재하기 때문에 해당 서비스를 중지시키기 위함"
GUIDELINE_THREAT="파일 시스템의 마운트 옵션을 변경하여 root 권한을 획득할 수 있으며, 로컬 공격자가 automountd 프로세스 권한으로 임의의 명령을 실행할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="automountd 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="automountd 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="automountd 서비스 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result=""
    audit_unix_automount HP-UX /etc/rc.config.d/nfsconf /etc/fstab /etc/auto_master /etc/auto.master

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
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
