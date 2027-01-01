#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-40
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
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
    local platform="$1" config="$2" table="${3-}"
    local file result reported="" configured=0 violations=0 unknown=0 live="조회 불가"
    local kind line open_shares=0 open_list=""
    local config_failed=0 open_failed=0
    local policy_files=("$config")
    if [[ "$platform" == Solaris ]]; then
        policy_files+=("$table")
    fi
    if unix_path_blocked "$config"; then
        config_failed=1
        open_failed=1
        unknown=$((unknown + 1))
    fi

    for file in "${policy_files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_unix_root_file "$file" 0644
        # 권한이 0644 이내이면 소유자만으로 취약 처리하지 않고 확인 대상으로 남긴다.
        if [[ "$diagnosis_result" == VULNERABLE && "$command_result" =~ 권한:\ ([0-7]{4}) ]] &&
           (( (8#${BASH_REMATCH[1]} & ~8#0644) == 0 )); then
            diagnosis_result="MANUAL"
        fi
        case "$diagnosis_result" in
            VULNERABLE) violations=$((violations + 1)) ;;
            MANUAL) unknown=$((unknown + 1)) ;;
        esac
        reported+="$command_result"$'\n'
    done
    if [[ -e "$config" || -L "$config" ]]; then
        if [[ -f "$config" ]] &&
           result=$(command_exec awk '{ sub(/#.*/, "") }
               /[^[:space:]]/ { n++; print "- 설정 위치: " FILENAME ":" NR "행" }
               END { print n+0 }' "$config" 2>/dev/null); then
            configured="${result##*$'\n'}"
            if [[ "$result" == *$'\n'* ]]; then reported+="${result%$'\n'*}"$'\n'; fi
        else
            config_failed=1
            unknown=$((unknown + 1))
        fi
    fi

    case "$platform" in
        AIX)
            if result=$(command_exec LC_ALL=C exportfs 2>/dev/null | awk 'NF { n++ } END { print n+0 }'); then
                live="${result}건"
            fi
            ;;
        HP-UX)
            if [[ -f "$table" ]] &&
               result=$(command_exec awk '!/^[[:space:]]*([#]|$)/ { n++ } END { print n+0 }' "$table" 2>/dev/null); then
                live="${result}건"
            fi
            ;;
        Solaris)
            if result=$(command_exec LC_ALL=C share -F nfs 2>/dev/null | awk 'NF { n++ } END { print n+0 }'); then
                live="${result}건"
            elif ! command -v share >/dev/null 2>&1; then
                live="share 명령 없음"
            fi
            ;;
    esac

    # 접근 제한이 없는 것이 확실한 공유만 센다.
    for file in "$config" "$table"; do
        # Solaris 11은 dfstab을 읽지 않으므로 현재 공유 목록만 본다.
        if [[ "$file" == "$config" ]]; then
            [[ "$(command_value uname -r 2>/dev/null)" != 5.11 ]] || continue
            kind=dfstab
        else
            kind=sharetab
        fi
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ ! -f "$file" ]] || ! result=$(unix_open_nfs_shares "$kind" "$platform" "$file"); then
            open_failed=1
            continue
        fi
        while read -r line; do
            [[ -n "$line" ]] || continue
            open_shares=$((open_shares + 1))
            open_list+=$'\n'"  - $file:${line}행"
        done <<< "$result"
    done

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="설정 및 실행 공유를 승인된 디렉터리·클라이언트·권한과 대조하세요."
    local declarations="${configured}건" opened="${open_shares}건"
    if (( config_failed )); then
        declarations="확인 불가"
        (( configured == 0 )) || declarations+=" (확인된 선언 ${configured}건)"
    fi
    if (( open_failed )); then
        opened="확인 불가"
        (( open_shares == 0 )) || opened+=" (확인된 공유 ${open_shares}건)"
    fi
    printf -v command_result -- '- 설정 선언: %s\n- 실행 공유: %s\n- 파일 권한 위반: %s건\n- 설정 조회 불가: %s건' "$declarations" "$live" "$violations" "$unknown"
    if [[ -n "$reported" ]]; then
        command_result+=$'\n'"${reported%$'\n'}"
    fi
    command_result+=$'\n'"- 모든 서버에 열린 공유: $opened$open_list"
    if (( open_shares > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="모든 서버에 열린 NFS 공유가 있습니다. 접근할 클라이언트를 지정하세요."
    fi
    if (( violations > 0 )); then
        inspection_summary="NFS 설정 파일이 소유자 또는 0644 권한 기준을 충족하지 않습니다."
        (( open_shares == 0 )) || inspection_summary+=" 모든 서버에 열린 공유도 있습니다."
        diagnosis_result="VULNERABLE"
        status="취약"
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
    audit_unix_nfs_access Solaris /etc/dfs/dfstab /etc/dfs/sharetab
    local service_state="" service_evidence="" service_query=""
    read_unix_service_state Solaris nfs /etc
    apply_unix_service_state NFS

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_file dfstab /etc/dfs/dfstab "공유 선언"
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
