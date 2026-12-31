#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-39
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 불필요한 NFS 서비스 비활성화
# @Description : NFS 서버 실행 상태와 공유 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_nfs_server() {
    local platform="$1" nfsconf="$2"
    shift 2
    local active=0 configured=0 unknown=0 result file shares=0 details="" protocol ports=0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="NFS 서버 실행 상태와 기관의 서비스 승인 여부를 확인하세요."

    if result=$(count_unix_daemons 'nfsd|rpc[.]nfsd|mountd|rpc[.]mountd|ganesha[.]nfsd|unfsd' details) &&
       [[ "${result%%$'\n'*}" =~ ^[0-9]+$ ]]; then
        active=$((active + ${result%%$'\n'*}))
        [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
    else
        unknown=$((unknown + 1))
    fi

    local helpers=0
    if result=$(count_unix_daemons '(rpc[.])?(statd|lockd)' details) && [[ "${result%%$'\n'*}" =~ ^[0-9]+$ ]]; then
        helpers="${result%%$'\n'*}"
        [[ "$result" != *$'\n'* ]] || details+=$'\n'"${result#*$'\n'}"
    else
        unknown=$((unknown + 1))
    fi

    case "$platform" in
        AIX)
            if result=$(command_exec LC_ALL=C lssrc -g nfs 2>/dev/null | awk '
                $1 ~ /^(nfsd|mountd|rpc[.]mountd)$/ {
                    if ($NF == "active") active=1
                    else if ($NF == "inoperative") inactive=1
                    else invalid=1
                }
                END {
                    if (active) print "active"
                    else if (inactive && !invalid) print "inactive"
                }
            '); then
                case "$result" in
                    active) active=$((active + 1)) ;;
                    inactive) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
        HP-UX)
            if result=$(read_unix_startup_switch "$nfsconf" NFS_SERVER); then
                case "$result" in
                    enabled) configured=$((configured + 1)) ;;
                    disabled) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
        Solaris)
            if result=$(command_exec LC_ALL=C svcs -H -o state svc:/network/nfs/server:default 2>/dev/null); then
                case "$result" in
                    online|degraded) active=$((active + 1)) ;;
                    disabled) ;;
                    offline|maintenance) configured=$((configured + 1)) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    for file in "$@"; do
        [[ -e "$file" || -L "$file" ]] || continue
        command_read_files "$file"
        if [[ -f "$file" ]] &&
           result="$(command_exec awk '{ sub(/#.*/, "") } /[^[:space:]]/ { count++ } END { print count+0 }' "$file" 2>/dev/null)" &&
           [[ "$result" =~ ^[0-9]+$ ]]; then
            shares=$((shares + result))
            (( result == 0 )) || details+=$'\n'"- 공유 설정 파일: $file (${result}줄)"
        else
            unknown=$((unknown + 1))
        fi
    done

    # 이름을 모르는 프로그램이 2049번 포트에서 수신하면 중지로 보지 않는다.
    for protocol in TCP UDP; do
        if result=$(count_unix_service_ports "$protocol" 2049); then
            ports=$((ports + result))
            (( result == 0 )) || details+=$'\n'"- 수신 포트: $protocol 2049 ${result}건"
        else
            unknown=$((unknown + 1))
            details+=$'\n'"- $protocol 수신 포트: 조회 불가"
        fi
    done

    # HP-UX·Solaris는 기동 스위치·SMF 비활성이 확인되면 남은 공유 설정을 참고로만 남긴다.
    [[ "$platform" != AIX ]] || configured=$((configured + shares))
    printf -v command_result -- '- NFS 서버 실행 근거: %s건\n- 설정 근거: %s건\n- 남은 공유 설정: %s건\n- 확인 불가: %s건\n- NFS 보조 데몬(statd·lockd): %s건' \
        "$active" "$configured" "$shares" "$unknown" "$helpers"
    if [[ "$platform" == Solaris ]] && ! command -v svcs >/dev/null 2>&1; then
        command_result+=$'\n- svcs: 명령 없음'
    fi
    command_result+="$details"
    if (( active == 0 && ports > 0 )); then
        inspection_summary="NFS 기본 포트(2049)가 열려 있습니다. 이 포트를 사용하는 프로그램이 NFS 서버인지 확인하세요."
    elif (( active == 0 && configured == 0 && unknown == 0 && helpers > 0 )); then
        inspection_summary="NFS 관련 데몬(statd·lockd)이 실행 중입니다. 업무상 필요한지 확인하세요."
    elif (( active == 0 && configured == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 실행 중인 NFS 서버나 활성 공유 설정을 찾지 못했습니다."
    fi
}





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
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_unix_nfs_server Solaris /etc/rc.config.d/nfsconf /etc/dfs/dfstab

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
