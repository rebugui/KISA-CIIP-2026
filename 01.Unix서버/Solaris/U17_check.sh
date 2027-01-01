#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-17
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 시스템 시작 스크립트 권한 설정
# @Description : /etc/init.d/* 권한 755 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_unix_startup_permissions() {
    local exec_end="$1"
    shift
    local path counts complete=true ls_flags=-ldnL
    local -a roots=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="시스템 시작 스크립트의 소유자와 쓰기 권한을 모두 확인할 수 없습니다."
    [[ "$(command_exec uname -s)" == AIX ]] && ls_flags=-eldnL
    command_result="- 시작 파일: 검색 가능한 시작 경로 또는 실행 셸 없음"

    for path in "$@"; do
        if [[ -d "$path" ]]; then
            roots+=("${path%/}/.")
        elif [[ -f "$path" ]]; then
            roots+=("$path")
        elif [[ -L "$path" || -e "$path" ]]; then
            complete=false
        fi
    done
    (( ${#roots[@]} > 0 )) && [[ -x "$BASH" ]] || return 0

    command_result="- 시작 파일: 검색 또는 집계 실패"
    counts="$(command_exec find "${roots[@]}" -xdev \( -type f -o -type d -o -type l \) \
        \( -exec "$BASH" -c "$(declare -f ciip_display_name)"'
            detail() {
                local display link target=""
                ciip_display_name display "${entry/\/.\///}"
                if [[ -L "$entry" ]] && link=$(LC_ALL=C ls -ldn "$entry" 2>/dev/null) &&
                   [[ "$link" == *"$entry -> "* ]]; then
                    ciip_display_name target "${link#*"$entry -> "}"
                    target=" (링크 대상 $target)"
                fi
                printf -- "- %s: %s%s, %s\n" "$1" "$display" "$target" "$2"
            }
            ls_flags=$1
            shift
            for entry do
                if ! metadata="$(LC_ALL=C ls "$ls_flags" "$entry" 2>/dev/null)"; then
                    printf "unknown\n"
                    detail "확인 필요" "소유자·권한 조회 불가"
                    continue
                fi
                read -r mode _ uid _ <<< "$metadata"
                if [[ "$ls_flags" == -eldnL && "${mode:10}" == "-" ]]; then
                    mode=${mode:0:10}
                fi
                if [[ ! "$mode" =~ ^[-d][rwxstST-]{9}[^[:space:]]*$ || ! "$uid" =~ ^[0-9]+$ ]]; then
                    printf "unknown\n"
                    detail "확인 필요" "소유자 UID ${uid:-알 수 없음}, 권한 ${mode:-알 수 없음}"
                    continue
                fi
                # 판단기준은 시작 스크립트 파일만 다룬다. 디렉터리 상태는 참고로만 센다.
                if [[ "$mode" == d* && ! -L "$entry" ]]; then
                    if [[ "$uid" != 0 || "${mode:8:1}" == w ]]; then printf "dirnote\n"; fi
                    continue
                fi
                if [[ "$mode" == -* ]]; then
                    printf "file\n"
                fi
                if [[ "$uid" != 0 || "${mode:8:1}" == w ]]; then
                    printf "violation\n"
                    detail "기준 미충족" "소유자 UID $uid, 권한 $mode"
                elif [[ "${mode:5:1}" == w || "${#mode}" -gt 10 || ( -L "$entry" && -d "$entry" ) ]]; then
                    printf "unknown\n"
                    detail "확인 필요" "소유자 UID $uid, 권한 $mode"
                fi
            done
        ' ciip-startup "$ls_flags" {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) 2>/dev/null |
        awk '
            /^- / { print; next }
            /^file$/ { files++ }
            /^violation$/ { violations++ }
            /^unknown$/ { unknown++ }
            /^dirnote$/ { dirnotes++ }
            END { printf "%d:%d:%d:%d", files, violations, unknown, dirnotes }
        ')" || complete=false
    local details=""
    if [[ "$counts" == *$'\n'* ]]; then
        details=$'\n'"${counts%$'\n'*}"
        counts=${counts##*$'\n'}
    fi
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local files="${BASH_REMATCH[1]}" violations="${BASH_REMATCH[2]}" unknown="${BASH_REMATCH[3]}"
        printf -v command_result -- '- 시작 파일: %s개\n- 기준 미충족: %s개\n- 확인 필요: %s개' "$files" "$violations" "$unknown"
        if [[ "$complete" == true ]]; then
            command_result+=$'\n- 검색 상태: 완료'
        else
            command_result+=$'\n- 검색 상태: 미완료 (발견한 항목만 집계)'
        fi
        command_result+="$details"
        command_result+=$'\n'"- 참고 디렉터리 (판정 제외): ${BASH_REMATCH[4]}개"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="시작 경로에 root 소유가 아니거나 기타 사용자가 쓸 수 있는 시작 파일이 있습니다."
        elif [[ "$complete" == true ]] && (( files > 0 && unknown == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 시작 파일의 소유권 및 쓰기 권한이 기준을 충족합니다."
        fi
    fi
}



ITEM_ID="U-17"
ITEM_NAME="시스템 시작 스크립트 권한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="시스템 시작 스크립트 파일을 관리자만 제어할 수 있게하여 비인가자들의 임의적인 파일 변조를 방지하기 위함"
GUIDELINE_THREAT="시스템 시작 스크립트 파일의 소유권 및 권한 설정이 미흡할 경우, 비인가자가 스크립트의 내용 변경 등을 통해 시스템 침입 등 악용할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="시스템 시작 스크립트 파일의 소유자가 root이고, 일반 사용자의 쓰기 권한이 제거된 경우"
GUIDELINE_CRITERIA_BAD="시스템 시작 스크립트 파일의 소유자가 root가 아니거나, 일반 사용자의 쓰기 권한이 부여된 경우"
GUIDELINE_REMEDIATION="시스템 시작 스크립트 파일 소유자 및 권한 변경 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result command_executed
    audit_unix_startup_permissions '+' /etc/rc*.d /etc/init.d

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

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
