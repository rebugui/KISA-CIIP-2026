#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-37
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : crontab 설정 파일 권한 설정 미흡
# @Description : /etc/crontab 권한 600 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

collect_schedule_files() {
    local directory="$1" entry
    if [[ ! -d "$directory" || ! -r "$directory" || ! -x "$directory" ]]; then
        unknown=$((unknown + 1))
        evidence+="- $directory: 검색 불가"$'\n'
        return
    fi

    for entry in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        if [[ -d "$entry" && ! -L "$entry" ]]; then
            collect_schedule_files "$entry"
        else
            files+=("$entry")
        fi
    done
}

audit_unix_schedule_permissions() {
    local command_directory="$1"
    shift
    status="수동진단"
    inspection_summary="cron 및 at의 점검 범위나 파일 메타데이터를 확인할 수 없습니다."
    local file directory metadata mode uid allowed evidence="" ls_flags
    ls_flags="$(unix_access_ls_flags)"
    local checked=0 violations=0 unknown=0
    local files=("$command_directory/crontab" "$command_directory/at")
    diagnosis_result="MANUAL"

    for directory in "$@"; do
        if unix_path_blocked "$directory"; then
            unknown=$((unknown + 1))
            evidence+="- $directory: 접근 거부로 조회 불가"$'\n'
            continue
        fi
        [[ -e "$directory" || -L "$directory" ]] || continue
        if [[ -d "$directory" ]]; then
            collect_schedule_files "$directory"
        else
            files+=("$directory")
        fi
    done

    for file in "${files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -p "$file" ]]; then
            # cron이 만드는 FIFO는 ls 권한으로 비교한다(root 소유, 0640 이내).
            metadata=$(command_exec LC_ALL=C ls "$ls_flags" "$file" 2>/dev/null) || metadata=""
            read -r mode _ uid _ <<< "$metadata"
            checked=$((checked + 1))
            evidence+="- $file: FIFO ${mode:-조회 불가}, UID ${uid:-확인 불가}"$'\n'
            if [[ ! "$mode" =~ ^p ]]; then
                unknown=$((unknown + 1))
            elif [[ "$uid" != 0 || ! "$mode" =~ ^p[r-][w-]-[r-]----- ]]; then
                violations=$((violations + 1))
            elif [[ ! "$mode" =~ ^p.{9}[.-]?$ ]]; then
                unknown=$((unknown + 1))
                evidence+="- $file: 확장 권한 추가 확인 필요"$'\n'
            fi
            continue
        fi
        if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):(-?[0-9]+)$ ]]; then
            unknown=$((unknown + 1))
            evidence+="- $file: 메타데이터 조회 불가"$'\n'
            continue
        fi
        mode="${BASH_REMATCH[1]}"
        uid="${BASH_REMATCH[2]}"
        allowed=0640
        case "$file" in
            "$command_directory/crontab"|"$command_directory/at") allowed=0750 ;;
        esac
        checked=$((checked + 1))
        evidence+="- $file: 권한 $mode, UID $uid"$'\n'
        if [[ "$uid" != 0 ]] || (( (8#$mode & ~8#$allowed) != 0 )); then
            violations=$((violations + 1))
        elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
            unknown=$((unknown + 1))
            evidence+="- $file: 확장 권한 또는 조회 상태 추가 확인 필요"$'\n'
        fi
    done

    printf -v command_result -- '- 조회: %s건\n- 기준 미충족: %s건\n- 확인 불가: %s건' "$checked" "$violations" "$unknown"
    [[ -z "$evidence" ]] || command_result+=$'\n'"${evidence%$'\n'}"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="cron 또는 at 관련 파일이 소유자 또는 권한 기준을 충족하지 않습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 cron 및 at 실행 파일과 설정 파일의 소유자와 권한이 기준을 충족합니다."
    fi
}






ITEM_ID="U-37"
ITEM_NAME="crontab 설정 파일 권한 설정 미흡"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="관리자 외에는 서비스를 사용할 수 없도록 설정하고 있는지 점검하기 위함"
GUIDELINE_THREAT="일반 사용자가 crontab 및 at 서비스를 사용할 수 있을 경우, 고의 또는 실수로 불법적인 예약 파일 실행으로 시스템 피해를 일으킬 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="crontab 및 at 명령어에 일반 사용자 실행 권한이 제거되어 있으며,cron 및 at 관련 파일 권한이 640 이하인 경우"
GUIDELINE_CRITERIA_BAD="crontab 및 at 명령어에 일반 사용자 실행 권한이 부여되어 있으며,cron 및 at 관련 파일 권한이 640 이상인 경우"
GUIDELINE_REMEDIATION="crontab 및 at 명령어 파일 권한 750 이하,cron 및 at 관련 파일 소유자 및 파일 권한 640 이하 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_unix_schedule_permissions /usr/bin /var/adm/cron /etc/cron.d /var/spool/cron/crontabs /var/spool/cron/atjobs \
        /etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny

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
