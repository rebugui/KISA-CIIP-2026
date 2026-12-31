#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-26
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : /dev에 존재하지 않는 device 파일 점검
# @Description : device 파일 무결성 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_device_inventory() {
    local directory="$1" exec_end="$2" counts complete=true
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/dev 파일 시스템을 모두 확인할 수 없습니다."
    command_result="- /dev 장치 목록: 조회 불가"

    [[ -d "$directory" && -x "$BASH" ]] || return 0
    counts="$(command_exec find "$directory" ${UNIX_DEVICE_SUBMOUNTS[@]+"${UNIX_DEVICE_SUBMOUNTS[@]}"} -xdev \( -type b -o -type c -o -type f -o -type l \) \
        \( -exec "$BASH" -c "$(declare -f ciip_display_name)"'
            for entry do
                if [[ -b "$entry" || -c "$entry" ]]; then
                    printf "device\n"
                    continue
                elif [[ -L "$entry" && ! -e "$entry" ]]; then
                    printf "broken\n"
                    kind="끊어진 링크"
                elif [[ -L "$entry" && -f "$entry" ]]; then
                    printf "filelink\n"
                    kind="일반 파일 링크"
                elif [[ ! -L "$entry" && -f "$entry" ]]; then
                    printf "file\n"
                    kind="일반 파일"
                else
                    continue
                fi
                ciip_display_name display "$entry"
                printf -- "- %s: %s\n" "$kind" "$display"
            done
        ' ciip-device {} "$exec_end" -o -exec /usr/bin/printf 'unknown\n' \; \) </dev/null 2>/dev/null |
        awk '
            /^- / { print; next }
            /^device$/ { devices++ }
            /^file$/ { files++ }
            /^filelink$/ { filelinks++ }
            /^broken$/ { broken++ }
            /^unknown$/ { unknown++ }
            END { printf "%d:%d:%d:%d:%d", devices, files, filelinks, broken, unknown }
        ')" || complete=false
    local details=""
    if [[ "$counts" == *$'\n'* ]]; then
        details=$'\n'"${counts%$'\n'*}"
        counts=${counts##*$'\n'}
    fi
    if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local devices="${BASH_REMATCH[1]}" files="${BASH_REMATCH[2]}" filelinks="${BASH_REMATCH[3]}"
        local broken="${BASH_REMATCH[4]}" unknown="${BASH_REMATCH[5]}"
        printf -v command_result -- '- 점검 대상: %s\n- 장치 노드: %s개\n- 일반 파일: %s개\n- 일반 파일 링크(판정 제외): %s개\n- 끊어진 링크(판정 제외): %s개\n- 확인 필요: %s개' \
            "$directory" "$devices" "$files" "$filelinks" "$broken" "$unknown"
        if [[ "$complete" == true ]]; then
            command_result+=$'\n- 검색 상태: 완료'
        else
            command_result+=$'\n- 검색 상태: 미완료'
        fi
        command_result+="$details"
        if [[ "$complete" == true ]] && (( unknown == 0 )); then
            # 가이드 점검 명령(find /dev -type f)대로 일반 파일만 판정하고 링크는 참고로 표시한다.
            if (( devices > 0 && files == 0 )); then
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="/dev에서 일반 파일을 발견하지 못했습니다."
            elif (( files > 0 )); then
                inspection_summary="/dev의 일반 파일을 장치 설정과 운영 승인 내역에 대조하세요."
            fi
        fi
    fi
}



ITEM_ID="U-26"
ITEM_NAME="/dev에 존재하지 않는 device 파일 점검"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="허용한 호스트만 서비스를 사용하게하여 서비스 취약점을 이용한 외부자 공격을 방지하기 위함"
GUIDELINE_THREAT="공격자는 rootkit 설정 파일들을 서버 관리자가 쉽게 발견하지 못하도록 /dev 디렉터리에 device 파일인 것처럼 위장하는 수법을 사용하는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="/dev 디렉터리에 대한 파일 점검 후 존재하지 않는 device 파일을 제거한 경우"
GUIDELINE_CRITERIA_BAD="/dev 디렉터리에 대한 파일 미점검 또는 존재하지 않는 device 파일을 방치한 경우"
GUIDELINE_REMEDIATION="major, minor number를 가지지 않는 device 파일 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result command_executed
    local submounts=() note="" point display
    if unix_read_mounts Solaris /dev; then
        submounts=(${UNIX_SUBMOUNTS[@]+"${UNIX_SUBMOUNTS[@]}"})
        for point in ${UNIX_NETWORK_MOUNTS[@]+"${UNIX_NETWORK_MOUNTS[@]}"}; do
            [[ "$point" == /dev || "$point" == /dev/* || "$point" == / ]] || continue
            ciip_display_name display "$point"
            note+="${note:+, }$display"
        done
        [[ -z "$note" ]] || note="장치 검색 범위의 네트워크 마운트 확인 필요: $note"
    else
        note="마운트 목록을 조회하지 못해 검색 범위를 확정할 수 없습니다."
    fi
    UNIX_DEVICE_SUBMOUNTS=(${submounts[@]+"${submounts[@]}"})
    audit_unix_device_inventory /dev '+'
    if [[ -n "$note" ]]; then
        command_result+=$'\n'"- 확인 범위: $note"
        if [[ "$diagnosis_result" == GOOD ]]; then
            diagnosis_result=MANUAL
            status=수동진단
            inspection_summary="$note"
        fi
    fi

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_inventory "- 일반 파일: "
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
