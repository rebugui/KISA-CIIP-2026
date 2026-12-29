#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-29
# ============================================================================
# [점검 항목 상세]
# @ID          : U-43
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : NIS, NIS +점검
# @Description : NIS 데몬 실행 상태와 NSS 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-43"
ITEM_NAME="NIS, NIS +점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전하지 않은 NIS 서비스를 비활성화하고 안전한 NIS + 서비스를 활성화하여 시스템의 보안성을 높이기 위함"
GUIDELINE_THREAT="NIS 서비스가 활성화된 경우, 비인가자가 타 시스템의 root 권한까지 탈취할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="NIS 서비스가 비활성화되어 있거나, 불가피하게 사용 시 NIS +서비스를 사용하는 경우"
GUIDELINE_CRITERIA_BAD="NIS 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="NIS 관련 서비스 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="NIS 사용 여부를 모두 확인할 수 없습니다."
    local command_result=""
    local active=0 enabled=0 nisplus=0 nss="" yp_config=0 process_file process_name svc

    local state_rc=0 state_unknown=0
    local running="" registered="" plus_names="" nss_lines="" yp_lines="" line display
    for svc in ypbind.service ypserv.service yppasswdd.service ypxfrd.service; do
        state_rc=0
        command_exec systemctl is-active --quiet "$svc" 2>/dev/null || state_rc=$?
        case "$state_rc" in
            0) active=1; running+=$'\n'"  - $svc" ;;
            3|4|127) ;;
            *) if [[ -r /proc/1/comm ]]; then command_read /proc/1/comm; fi
               if [[ ! -r /proc/1/comm || "$(</proc/1/comm)" == systemd ]]; then state_unknown=1; fi ;;
        esac
        if command_exec systemctl is-enabled --quiet "$svc" 2>/dev/null; then
            enabled=1
            registered+=$'\n'"  - $svc"
        fi
    done
    if [[ -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null; then
                case "$process_name" in
                    ypbind|ypserv|rpc.yppasswdd|rpc.ypxfrd|ypxfrd|rpc.ypupdated|ypupdated)
                        active=1; running+=$'\n'"  - $process_name ($process_file)" ;;
                    rpc.nisd|nisd) nisplus=1; plus_names+=$'\n'"  - $process_name ($process_file)" ;;
                esac
            fi
        done
    fi
    nss="$(command_exec awk '
        { sub(/#.*/, ""); if ($1 == "netgroup:") next; line=$0; sub(/^[^:]*:/, "") }
        { for (i=1; i<=NF; i++) if ($i == "nis") { sources++; print NR ": " line } }
        END { print sources+0 }
    ' /etc/nsswitch.conf 2>/dev/null)" || nss=""
    if [[ "$nss" == *$'\n'* ]]; then
        while IFS= read -r line; do
            ciip_display_name display "$line"
            nss_lines+=$'\n'"  - /etc/nsswitch.conf:$display"
        done <<< "${nss%$'\n'*}"
        nss=${nss##*$'\n'}
    fi
    local yp_label="기본 경로에서 파일을 찾지 못함"
    if [[ -e /etc/yp.conf || -L /etc/yp.conf ]]; then
        if [[ -f /etc/yp.conf ]]; then
            yp_config="$(command_exec awk '{ sub(/#.*/, "") } NF { n++; print NR ": " $0 } END { print n+0 }' /etc/yp.conf 2>/dev/null)" || yp_config=""
            if [[ "$yp_config" == *$'\n'* ]]; then
                while IFS= read -r line; do
                    ciip_display_name display "$line"
                    yp_lines+=$'\n'"  - /etc/yp.conf:$display"
                done <<< "${yp_config%$'\n'*}"
                yp_config=${yp_config##*$'\n'}
            fi
        else
            yp_config=""
        fi
        yp_label="${yp_config:-확인 불가 (설정 조회 실패)}"
    fi
    local daemon="확인되지 않음" startup="확인되지 않음" plus="확인되지 않음"
    if (( active )); then daemon="발견"; fi
    if (( enabled )); then startup="발견"; fi
    if (( nisplus )); then plus="발견"; fi
    command_result="- NIS 데몬 실행 근거: $daemon$running"$'\n'"- 기동 등록 근거: $startup$registered"$'\n'"- NIS+ 실행 근거: $plus$plus_names"
    command_result+=$'\n'"- NSS nis 항목 수: ${nss:-확인 불가 (조회 실패)}$nss_lines"$'\n'"- /etc/yp.conf 설정 행 수: $yp_label$yp_lines"
    if (( active > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="NIS 데몬이 실행 중입니다."
    elif [[ "$state_unknown" == 0 && -r /proc/self/comm && "$nss" == 0 && "$yp_config" == 0 && "$enabled" == 0 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 NIS 실행 또는 활성 설정을 찾지 못했습니다."
    elif [[ "$enabled" == 1 || "$nss" =~ ^[1-9][0-9]*$ || "$yp_config" =~ ^[1-9][0-9]*$ ]]; then
        inspection_summary="NIS 기동 또는 클라이언트 설정이 있습니다. 실제 연결 및 사용 여부를 확인하세요."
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
