#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-45
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 메일 서비스 버전 점검
# @Description : Sendmail/Postfix 버전 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

ITEM_ID="U-45"
ITEM_NAME="메일 서비스 버전 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="메일 서비스 사용 목적 검토 및 취약점이 없는 버전의 사용 유무 점검으로 최적화된 메일 서비스의 운영하기 위함"
GUIDELINE_THREAT="취약점이 발견된 메일 버전의 경우 버퍼 오버 플로우(Buffer Overflow) 공격에 의한 시스템 권한 획득 및 주요 정보 노출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="메일 서비스 버전이 최신 버전인 경우"
GUIDELINE_CRITERIA_BAD="메일 서비스 버전이 최신 버전이 아닌 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 패치 관리 정책을 수립하여 주기적으로 패치 적용 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="메일 서버의 실제 실행 버전을 벤더 권고 및 기관 승인 버전과 대조하세요."
    local package_errors=0
    local command_result="- 메일 서버 패키지: 확인 불가 (dpkg-query 없음)"
    command_none "dpkg-query 명령이 없어 패키지를 조회하지 못함"
    local package package_status version inventory="" installed=0 missing=0 exim_installed=false
    local approved="${CIIP_DEBIAN_APPROVED_MTA_VERSIONS:-}" approval_available=false
    if [[ -n "$approved" && -f "$approved" && -r "$approved" ]] &&
       command_exec awk '
           /^$/ { next }
           /^(postfix|exim4-daemon-light|exim4-daemon-heavy|sendmail-bin)=[0-9A-Za-z.+:~_-]+$/ { valid++; next }
           { invalid++ }
           END { exit (invalid || !valid) }
       ' "$approved"; then
        approval_available=true
    fi

    if command -v dpkg-query >/dev/null 2>&1; then
        for package in postfix exim4-daemon-light exim4-daemon-heavy sendmail-bin; do
            package_status="$(command_exec dpkg-query -W -f='${Status}|${Version}' "$package" 2>/dev/null)" || {
                if (( $? > 1 )); then package_errors=$((package_errors + 1)); fi
                continue
            }
            [[ "${package_status%%|*}" == "install ok installed" ]] || continue
            version="${package_status#*|}"
            [[ "$version" =~ ^[0-9A-Za-z.+:~_-]+$ ]] || continue
            installed=$((installed + 1))
            case "$package" in exim4-daemon-*) exim_installed=true ;; esac
            inventory+="- 설치 패키지: ${package} ${version}"$'\n'
            if [[ "$approval_available" == true ]] && ! command_exec grep -Fxq -- "$package=$version" "$approved"; then
                missing=$((missing + 1))
            fi
        done
        if (( package_errors )); then
            command_result="- 설치된 메일 서버 패키지: 확인 불가 (dpkg-query 실패 ${package_errors}건)"$'\n'"${inventory}"
        else
            command_result="- 설치된 메일 서버 패키지: ${installed}개"$'\n'"${inventory}"
        fi
        if [[ "$approval_available" == true ]]; then
            command_result+="- 승인 버전 목록: 사용 (${approved}), 불일치 ${missing}개"
        else
            command_result+="- 승인 버전 목록: 사용하지 않음 (지정하지 않았거나 읽을 수 없음)"
        fi
        local proc_dir process_name argument exim_running=0 exim_verified=0 is_daemon
        if [[ "$exim_installed" == true ]]; then
            local proc_error=false executable_error=false
            [[ -r /proc/1/comm && -r /proc && -x /proc ]] || proc_error=true
            command_processes
            for proc_dir in /proc/[0-9]*; do
                if ! { read -r process_name <"$proc_dir/comm"; } 2>/dev/null ||
                   [[ -z "$process_name" ]]; then
                    [[ ! -d "$proc_dir" ]] || proc_error=true
                    continue
                fi
                [[ "$process_name" == exim4 ]] || continue
                is_daemon=false
                command_read -0 "$proc_dir/cmdline"
                while IFS= read -r -d '' argument; do
                    case "$argument" in -bd|-bdf) is_daemon=true; break ;; esac
                done 2>/dev/null <"$proc_dir/cmdline" || proc_error=true
                [[ "$is_daemon" == true ]] || continue
                exim_running=$((exim_running + 1))
                if [[ "$proc_dir/exe" -ef /usr/sbin/exim4 ]]; then
                    exim_verified=$((exim_verified + 1))
                elif [[ ! -e "$proc_dir/exe" ]]; then
                    executable_error=true
                fi
            done
            if [[ "$proc_error" == true ]]; then
                command_result+=$'\n- 실행 중인 Exim SMTP 데몬: 확인 불가 (/proc 조회 실패)'
            elif [[ "$executable_error" == true ]]; then
                command_result+=$'\n'"- 실행 중인 Exim SMTP 데몬: ${exim_running}개 (실행 파일 조회 실패로 일치 여부 확인 불가)"
            else
                command_result+=$'\n'"- 실행 중인 Exim SMTP 데몬: ${exim_running}개 (/usr/sbin/exim4와 일치 ${exim_verified}개)"
            fi
        fi
        if (( missing > 0 )); then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="기관 승인 목록과 일치하지 않는 메일 서버 버전이 있습니다. 승인 목록 갱신 여부, 실제 사용 여부, 최신 보안 패치 적용을 확인하세요."
        elif [[ "$approval_available" == true && "$exim_installed" == true ]] &&
             (( installed == 1 && exim_running > 0 && exim_verified == exim_running )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 Exim SMTP 데몬이 기관 승인 패키지의 설치 실행 파일을 사용하고 있습니다."
        elif (( installed > 0 )) && [[ "$approval_available" == true ]]; then
            inspection_summary="설치 패키지가 승인 버전과 일치합니다. 실제 데몬이 해당 빌드로 실행 중인지 확인하세요."
        fi
    fi

    if [[ "$diagnosis_result" == GOOD ]]; then
        local other_mta="" mta_file mta_name
        command_processes
        for mta_file in /proc/[0-9]*/comm; do
            { read -r mta_name <"$mta_file"; } 2>/dev/null || continue
            case "$mta_name" in master|sendmail|smtpd|opensmtpd) other_mta="$mta_name"; break ;; esac
        done
        if [[ -n "$other_mta" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="Exim 외의 메일 서버로 보이는 프로세스(${other_mta})가 실행 중입니다. 종류와 버전을 확인하세요."
            command_result+=$'\n'"- 다른 메일 프로세스: ${other_mta}"
        fi
    fi

    local service_state service_evidence
    read_linux_service_state smtp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state SMTP
    else
        command_result+=$'\n'"$service_evidence"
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
