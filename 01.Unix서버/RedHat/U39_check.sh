#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-39
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : 불필요한 NFS 서비스 비활성화
# @Description : NFS 서비스 비활성화 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-39"
ITEM_NAME="불필요한 NFS 서비스 비활성화"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="NFS(Network File System) 서비스는 한 서버의 파일을 많은 서비스 서버들이 공유하여 사용할 때 이용하는 서비스지만 이를 이용한 침해 사고 위험성이 높으므로 사용하지 않는 경우 중지하기 위함"
GUIDELINE_THREAT="NFS 서비스는 서버의 디스크를 클라이언트와 공유하는 서비스로 적정한 보안 설정이 적용되어 있지 않다면 불필요한 파일 공유로 인한 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 NFS 서비스 관련 데몬이 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="불필요한 NFS 서비스 관련 데몬이 활성화된 경우"
GUIDELINE_REMEDIATION="NFS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 ※ 로컬 서버에 마운트되어 있는 디렉터리 제거 및 공유 디렉터리 제거 후 서비스 중지 가능"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="NFS 서버 실행 상태와 기관의 서비스 승인 여부를 확인하세요."
    local command_result=""
    local svc process_file process_name threads="" active=0 configured=0 unknown=0 file count
    local active_names="" shares="" display failures=""
    for svc in nfs-kernel-server nfs-server nfs-ganesha; do
        local state_rc=0
        command_exec systemctl is-active --quiet "$svc" 2>/dev/null || state_rc=$?
        case "$state_rc" in
            0) active=1; active_names+=$'\n'"  - $svc.service" ;;
            3|4|127) ;;
            *) if [[ -r /proc/1/comm ]]; then command_read /proc/1/comm; fi
               if [[ ! -r /proc/1/comm || "$(</proc/1/comm)" == systemd ]]; then
                   unknown=$((unknown + 1))
                   failures+=$'\n'"  - $svc.service"
               fi ;;
        esac
        if [[ -x "/etc/init.d/$svc" ]] && command_exec service "$svc" status >/dev/null 2>&1; then
            active=1
            active_names+=$'\n'"  - /etc/init.d/$svc"
        fi
    done
    if [[ -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null; then
                case "$process_name" in
                    nfsd|rpc.nfsd|rpc.mountd|ganesha.nfsd)
                        active=1
                        active_names+=$'\n'"  - $process_name ($process_file)"
                        break ;;
                esac
            fi
        done
    else
        unknown=$((unknown + 1))
        failures+=$'\n  - /proc/self/comm'
    fi
    if [[ -r /proc/fs/nfsd/threads ]]; then
        command_read /proc/fs/nfsd/threads
        if read -r threads </proc/fs/nfsd/threads && [[ "$threads" =~ ^[0-9]+$ ]]; then
            if (( 10#$threads > 0 )); then
                active=1
                active_names+=$'\n'"  - /proc/fs/nfsd/threads ($threads)"
            fi
        else
            unknown=$((unknown + 1))
            failures+=$'\n  - /proc/fs/nfsd/threads'
        fi
    fi

    local directory_evidence=""
    if [[ ( -e /etc/exports.d || -L /etc/exports.d ) &&
          ( ! -d /etc/exports.d || ! -r /etc/exports.d || ! -x /etc/exports.d ) ]]; then
        unknown=$((unknown + 1))
        directory_evidence=$'\n- /etc/exports.d: 공유 설정 파일 목록 조회 불가'
    fi
    for file in /etc/exports /etc/exports.d/*.exports; do
        [[ -e "$file" || -L "$file" ]] || continue
        ciip_display_name display "$file"
        command_read_files "$file"
        if [[ -f "$file" ]] &&
            count="$(command_exec awk '{ sub(/#.*/, "") } /[^[:space:]]/ { n++ } END { print n+0 }' "$file" 2>/dev/null)"; then
            configured=$((configured + count))
            (( count == 0 )) || shares+=$'\n'"  - $display (${count}행)"
        else
            unknown=$((unknown + 1))
            failures+=$'\n'"  - $display"
        fi
    done
    command_result="- NFS 서버 실행 근거: 확인되지 않음"
    if (( active )); then command_result="- NFS 서버 실행 근거: 발견"; fi
    command_result+="$active_names"$'\n'"- 조회한 공유 설정 행: ${configured}개$shares"$'\n'"- 조회 실패: ${unknown}건$failures${directory_evidence}"
    if (( active == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 호스트 범위에서 NFS 서버 실행을 찾지 못했습니다."
    fi

    if [[ "$diagnosis_result" == GOOD ]]; then
        local helpers="" helper
        for helper in nfs-blkmap nfs-idmapd rpc-statd; do
            command_exec systemctl is-active --quiet "$helper.service" 2>/dev/null && helpers+="$helper "
        done
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            { read -r process_name <"$process_file"; } 2>/dev/null || continue
            case "$process_name" in blkmapd|rpc.idmapd|rpc.statd|lockd|rpc.lockd) helpers+="$process_name " ;; esac
        done
        if [[ -n "$helpers" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="NFS 관련 데몬이 실행 중입니다. 업무상 필요한지 확인하세요: ${helpers% }"
            command_result+=$'\n'"- NFS 관련 데몬: ${helpers% }"
        fi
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
