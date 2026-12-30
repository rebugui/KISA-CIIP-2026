#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-37
# @Category    : Unix Server
# @Platform    : RedHat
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

audit_linux_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${file}의 소유자와 권한을 확인할 수 없습니다."
    command_result=""
    local metadata listing
    if [[ -f "$file" ]] &&
       metadata="$(command_exec stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" &&
       [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
        local owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}"
        command_result="- ${file}: 소유자 UID ${owner} (${name}), 권한 ${mode}"
        if { [[ "$owner" == 0 ]] || [[ "$allow_service_owners" == true && "$name" =~ ^(bin|sys)$ ]]; } && (( (8#$mode & ~(8#$allowed)) == 0 )); then
            if ! listing="$(command_exec LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
                [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
                command_result+=$'\n'"- ${file} 확장 ACL: 확인 불가 (권한 표시 확인 필요)"
                inspection_summary="${file}의 유효 접근 권한을 확인하세요."
                return 0
            fi
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="${file} 소유자가 허용되며 권한이 ${allowed}의 허용 비트 범위에 있습니다."
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="${file} 소유자가 허용되지 않거나 ${allowed}의 허용 비트 범위를 벗어났습니다."
        fi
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
    local status="" inspection_summary="" command_result=""
    command_none "cron·at 기본 경로에서 권한을 조회할 일반 파일을 확인하지 못함"
    local file mode checked=0 violations=0 unknown=0 evidence=""
    if [[ ( -e /etc/cron.d || -L /etc/cron.d ) &&
          ( ! -d /etc/cron.d || ! -r /etc/cron.d || ! -x /etc/cron.d ) ]]; then
        unknown=$((unknown + 1))
        evidence+="- /etc/cron.d: 확인 불가 (디렉터리 목록 또는 검색 권한 확인 필요)"$'\n'
    fi
    for file in /usr/bin/crontab /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/batch /etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny /etc/cron.d/*; do
        [[ -e "$file" || -L "$file" ]] || continue
        mode=0640
        case "$file" in
            /usr/bin/batch) mode=0755 ;;
            /usr/bin/*) mode=0750 ;;
        esac
        audit_linux_root_file "$file" "$mode"
        case "$diagnosis_result" in
            GOOD) checked=$((checked + 1)) ;;
            VULNERABLE) checked=$((checked + 1)); violations=$((violations + 1)) ;;
            *) unknown=$((unknown + 1)) ;;
        esac
        evidence+="${command_result:-- $file: 확인 불가 (일반 파일 또는 메타데이터 미확인)}"$'\n'
    done
    # 주기별 실행 폴더는 소유자와 쓰기 권한을, 안의 스크립트는 가이드의 cron 관련 파일 기준(640 이하)을 적용한다.
    local folder name owner note display metadata listing scripts=0
    for folder in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        if [[ -x /etc && ! -e "$folder" && ! -L "$folder" ]]; then
            evidence+="- ${folder}: 없음"$'\n'
            continue
        fi
        if [[ ! -d "$folder" || ! -r "$folder" || ! -x "$folder" ]]; then
            unknown=$((unknown + 1))
            evidence+="- ${folder}: 확인 불가 (디렉터리 목록 또는 검색 권한 확인 필요)"$'\n'
            continue
        fi
        for file in "$folder" "$folder"/*; do
            [[ -e "$file" || -L "$file" ]] || continue
            [[ "$file" == "$folder" || ! -d "$file" ]] || continue
            ciip_display_name display "$file"
            if ! metadata="$(command_exec stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" ||
               [[ ! "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
                unknown=$((unknown + 1))
                evidence+="- ${display}: 확인 불가 (소유자·권한 조회 실패)"$'\n'
                continue
            fi
            owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}" note=""
            [[ ! -f "$file" ]] || checked=$((checked + 1))
            if [[ "$owner" != 0 ]] || (( 8#$mode & 0022 )); then
                violations=$((violations + 1))
                note=" (root 소유가 아니거나 그룹·기타 사용자가 쓸 수 있음)"
            elif [[ -f "$file" ]] && (( 8#$mode & ~0640 )); then
                violations=$((violations + 1))
                note=" (640 초과)"
            elif ! listing="$(command_exec LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
                 [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
                unknown=$((unknown + 1))
                note=", 확장 ACL 또는 권한 표시 확인 필요"
            fi
            if [[ -f "$file" ]] && (( 8#$mode & 0100 )); then
                scripts=$((scripts + 1))
                if [[ "$note" == *")" ]]; then note="${note%)}, "; else note+=" ("; fi
                note+="640으로 바꾸면 실행되지 않음)"
            fi
            evidence+="- ${display}: 소유자 UID ${owner} (${name}), 권한 ${mode}${note}"$'\n'
        done
    done
    # run-parts는 이름이 .으로 시작하는 파일을 실행하지 않으므로 판정에서 빼고 참고로만 표시한다.
    local hidden="" hidden_count=0
    for file in /etc/cron.hourly/.[!.]* /etc/cron.daily/.[!.]* /etc/cron.weekly/.[!.]* /etc/cron.monthly/.[!.]*; do
        [[ -f "$file" ]] || continue
        hidden_count=$((hidden_count + 1))
        ciip_display_name display "$file"
        metadata="$(command_exec stat -Lc '소유자 UID %u (%U), 권한 %a' -- "$file" 2>/dev/null)" || metadata="소유자·권한 확인 불가"
        hidden+=$'\n'"  - ${display}: ${metadata}"
    done
    (( hidden_count == 0 )) || evidence+="- 실행되지 않는 숨김 파일(참고, 판정 제외): ${hidden_count}건${hidden}"$'\n'
    # 사용자 작업 목록(spool). 디렉터리를 볼 수 없으면 확인 불가로 둔다.
    local spool
    for spool in /var/spool/cron /var/spool/cron/crontabs /var/spool/cron/atjobs /var/spool/at; do
        [[ -e "$spool" || -L "$spool" ]] || continue
        if [[ ! -d "$spool" || ! -r "$spool" || ! -x "$spool" ]]; then
            unknown=$((unknown + 1))
            evidence+="- $spool: 확인 불가 (디렉터리 목록 또는 검색 권한 확인 필요)"$'\n'
            continue
        fi
        for file in "$spool"/*; do
            [[ -f "$file" ]] || continue
            # 작업 목록은 해당 사용자가 소유하는 것이 정상이므로 권한만 본다.
            local job_mode=""
            if job_mode="$(command_exec stat -Lc '%a' -- "$file" 2>/dev/null)" && [[ "$job_mode" =~ ^[0-7]{1,4}$ ]]; then
                checked=$((checked + 1))
                (( (8#$job_mode & ~0640) == 0 )) || violations=$((violations + 1))
                evidence+="- $file: 권한 $job_mode"$'\n'
            else
                unknown=$((unknown + 1))
                evidence+="- $file: 확인 불가 (권한 조회 실패)"$'\n'
            fi
        done
    done
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="cron 및 at의 기본 경로와 실제 사용 여부를 확인하세요."
    command_result="- 조회: ${checked}건"$'\n'"- 기준 미충족: ${violations}건"$'\n'"- 확인 불가: ${unknown}건"
    if [[ -n "$evidence" ]]; then command_result+=$'\n'"${evidence%$'\n'}"; fi
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="cron 또는 at 관련 파일이 소유자 또는 권한 기준을 충족하지 않습니다."
        if (( scripts > 0 )); then
            inspection_summary+=" 주기별 폴더의 스크립트 ${scripts}건은 권한을 640으로 바꾸면 실행되지 않으므로, 필요한 예약 작업인지 확인하고 다른 실행 방법을 마련한 뒤 조치하세요."
        fi
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 cron 및 at 실행 파일과 설정 파일의 소유자와 권한이 기준을 충족합니다."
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
