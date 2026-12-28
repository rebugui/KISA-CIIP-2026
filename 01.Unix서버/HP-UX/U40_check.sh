#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-40
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : NFS 접근 통제
# @Description : NFS exports 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_nfs_access() {
    local platform="$1" config="$2" table="${3-}" dfstab="${4-}"
    local file result reported="" configured=0 violations=0 unknown=0 live="조회 불가"
    local policy_files=("$config")
    if [[ "$platform" == Solaris ]]; then
        policy_files+=("$table")
    fi
    if [[ -n "$dfstab" ]]; then
        policy_files+=("$dfstab")
        if [[ -d "${dfstab%/*}" && ! -x "${dfstab%/*}" ]]; then
            unknown=$((unknown + 1))
        fi
    fi

    for file in "${policy_files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_unix_root_file "$file" 0644
        # 권한이 0644 이내이면 소유자만으로 취약 처리하지 않고 확인 대상으로 남긴다.
        if [[ "$diagnosis_result" == VULNERABLE && "$command_result" =~ 권한\ ([0-7]{4}), ]] &&
           (( (8#${BASH_REMATCH[1]} & ~8#0644) == 0 )); then
            diagnosis_result="MANUAL"
        fi
        case "$diagnosis_result" in
            VULNERABLE) violations=$((violations + 1)) ;;
            MANUAL) unknown=$((unknown + 1)) ;;
        esac
        reported+="$command_result"$'\n'
    done
    for file in "$config" ${dfstab:+"$dfstab"}; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] &&
           result=$(command_ran "awk { sub(/#.*/, \"\") } /[^[:space:]]/ { n++ } END { print n+0 } $file"; awk '{ sub(/#.*/, "") } /[^[:space:]]/ { n++ } END { print n+0 }' "$file" 2>/dev/null); then
            configured=$((configured + result))
        else
            unknown=$((unknown + 1))
        fi
    done

    case "$platform" in
        AIX)
            command_executed="NFS 설정 파일 메타데이터 및 옵션 없는 exportfs 목록 조회"
            if result=$(command_ran "exportfs"; LC_ALL=C exportfs 2>/dev/null | awk 'NF { n++ } END { print n+0 }'); then
                live="${result}건"
            fi
            ;;
        HP-UX)
            command_executed="NFS 설정 파일 메타데이터 및 xtab 공유 목록 조회"
            if [[ -f "$table" ]] &&
               result=$(command_ran "awk !/^[[:space:]]*([#]|\$)/ { n++ } END { print n+0 } $table"; awk '!/^[[:space:]]*([#]|$)/ { n++ } END { print n+0 }' "$table" 2>/dev/null); then
                live="${result}건"
            fi
            ;;
        Solaris)
            command_executed="dfstab·sharetab 메타데이터 및 share -F nfs 목록 조회"
            if result=$(command_ran "share -F nfs"; LC_ALL=C share -F nfs 2>/dev/null | awk 'NF { n++ } END { print n+0 }'); then
                live="${result}건"
            fi
            ;;
    esac

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="설정 및 실행 공유를 승인된 디렉터리·클라이언트·권한과 대조하세요."
    command_result="설정 선언 ${configured}건, 실행 공유 ${live}, 파일 권한 위반 ${violations}건, 설정 조회 불가 ${unknown}건"
    if [[ -n "$reported" ]]; then
        command_result+=$'\n'"${reported%$'\n'}"
    fi
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="NFS 설정 파일이 소유자 또는 0644 권한 기준을 충족하지 않습니다."
    fi
}







ITEM_ID="U-40"
ITEM_NAME="NFS 접근 통제"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="접근 권한이 없는 비인가자의 접근을 통제하기 위함"
GUIDELINE_THREAT="접근 통제 설정이 적절하지 않을 경우, 인증 절차 없이 비인가자가 디렉터리나 파일의 접근이 가능하며, 해당 공유 시스템에 원격으로 마운트하여 중요 파일을 변조하거나 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="접근 통제가 설정되어 있으며 NFS 설정 파일 접근 권한이 644 이하인 경우"
GUIDELINE_CRITERIA_BAD="접근 통제가 설정되어 있지 않고 NFS 설정 파일 접근 권한이 644를 초과하는 경우"
GUIDELINE_REMEDIATION="NFS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 불가피하게 사용 시 접근 통제 설정 및 NFS 설정 파일 접근 권한 644 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_unix_nfs_access HP-UX /etc/exports /etc/xtab /etc/dfs/dfstab
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state HP-UX nfs /etc
    apply_unix_service_state NFS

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

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
