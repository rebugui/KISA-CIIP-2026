#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-41
# @Category    : Unix Server
# @Platform    : RedHat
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


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="자동 마운트 설정과 실제 서비스 상태를 대조하세요."
    local command_result=""
    local active=0 enabled=0 schedules=0 mount_count="" process_file process_name
    local matched="" locations=""

    local state_rc=0 state_unknown=0
    command_exec systemctl is-active --quiet autofs.service amd.service automountd.service 2>/dev/null || state_rc=$?
    case "$state_rc" in
        0) active=1 ;;
        3|4|127) ;;
        *) if [[ -r /proc/1/comm ]]; then command_read /proc/1/comm; fi
           if [[ ! -r /proc/1/comm || "$(</proc/1/comm)" == systemd ]]; then state_unknown=1; fi ;;
    esac
    if command_exec systemctl is-enabled --quiet autofs.service amd.service automountd.service 2>/dev/null; then
        enabled=1
    fi
    if [[ -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null; then
                case "$process_name" in automount|automountd|amd) active=1; matched="$process_name"; break ;; esac
            fi
        done
    fi
    command_read_files /etc/fstab
    schedules="$(command_exec awk '
        /^[[:space:]]*#/ { next }
        $4 ~ /(^|,)x-systemd[.]automount(,|$)/ || $3 == "autofs" { n++; rows=rows (n>1 ? ", " : "") NR "행" }
        END { print n+0 ":" rows }
    ' /etc/fstab 2>/dev/null)" || schedules=""
    if [[ "$schedules" == *:* ]]; then
        locations="${schedules#*:}"
        schedules="${schedules%%:*}"
    fi
    mount_count="$(command_exec awk '/ - autofs / && $5 != "/proc/sys/fs/binfmt_misc" { n++ } END { print n+0 }' /proc/self/mountinfo 2>/dev/null)" || mount_count=""
    local daemon="확인되지 않음" startup="확인되지 않음" entries="확인 불가 (조회 실패)" mounts="확인 불가 (조회 실패)"
    if (( active )); then daemon="발견"; fi
    if (( enabled )); then startup="발견"; fi
    if [[ -n "$schedules" ]]; then entries="${schedules}건"; fi
    if [[ -n "$mount_count" ]]; then mounts="${mount_count}건"; fi
    if [[ -n "$matched" ]]; then daemon+=" ($matched)"; fi
    if [[ -n "$locations" ]]; then entries+=" ($locations)"; fi
    command_result="- 자동 마운트 데몬 실행 근거: $daemon"$'\n'"- 기동 등록 근거: $startup"
    command_result+=$'\n'"- /etc/fstab 자동 마운트 설정: $entries"$'\n'"- autofs 마운트: $mounts"
    if (( active > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="자동 마운트 데몬이 실행 중입니다."
    elif [[ "$state_unknown" == 0 && -r /proc/self/comm && "$enabled" == 0 && "$schedules" == 0 && "$mount_count" == 0 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 호스트 범위에서 자동 마운트 데몬이나 활성 마운트를 찾지 못했습니다."
    fi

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
