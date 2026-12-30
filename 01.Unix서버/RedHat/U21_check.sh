#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-21
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : /etc/(r)syslog.conf 파일 소유자 및 권한 설정
# @Description : root:root 644 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/linux_rsyslog_scope.sh"

audit_linux_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${file}의 소유자와 권한을 확인할 수 없습니다."
    command_result="- $file 소유자·권한: 확인 불가 (파일 없음 또는 조회 실패)"
    local metadata listing
    if [[ -f "$file" ]] &&
       metadata="$(command_exec stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" &&
       [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
        local owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}"
        command_result="- $file 소유자: $name (UID $owner)"$'\n'"- $file 권한: $mode"
        if { [[ "$owner" == 0 ]] || [[ "$allow_service_owners" == true && "$name" =~ ^(bin|sys)$ ]]; } && (( (8#$mode & ~(8#$allowed)) == 0 )); then
            if ! listing="$(command_exec LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
                [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
                command_result+=$'\n'"- $file 확장 ACL: 확인 필요 (권한 표시 또는 ls 수집 실패)"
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



ITEM_ID="U-21"
ITEM_NAME="/etc/(r)syslog.conf 파일 소유자 및 권한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="/etc/(r)syslog.conf 파일의 권한 적절성을 점검하여, 비인가자의 임의적인 /etc/(r)syslog.conf 파일 변조를 방지하기 위함"
GUIDELINE_THREAT="/etc/(r)syslog.conf 파일의 설정 내용을 참조하여 로그의 저장 위치가 노출되며 로그를 기록하지 않도록 설정하거나 대량의 로그를 기록하게하여 시스템과 부하를 유도할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="/etc/(r)syslog.conf 파일의 소유자가 root(또는 bin, sys)이고, 권한이 640 이하인 경우"
GUIDELINE_CRITERIA_BAD="/etc/(r)syslog.conf 파일의 소유자가 root(또는 bin, sys)가 아니거나, 권한이 640 이하가 아닌 경우"
GUIDELINE_REMEDIATION="/etc/(r)syslog.conf 파일 소유자 및 권한 변경 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result=""
    command_none "기본 설정 파일과 rsyslogd 프로세스를 조회할 수 없음"
    local file line evidence="" checked=0 failed=0 unknown=0
    for file in /etc/syslog.conf /etc/rsyslog.conf; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_linux_root_file "$file" 0640 true
        case "$diagnosis_result" in
            GOOD) checked=$((checked + 1)) ;;
            VULNERABLE) checked=$((checked + 1)); failed=$((failed + 1)) ;;
            *) unknown=$((unknown + 1)) ;;
        esac
        evidence+="${command_result:-$file 조회 불가}"$'\n'
    done

    ciip_linux_rsyslog_scope /etc/rsyslog.conf /proc
    for file in ${ciip_rsyslog_files[@]+"${ciip_rsyslog_files[@]}"}; do
        [[ "$file" != /etc/syslog.conf && "$file" != /etc/rsyslog.conf ]] || continue
        audit_linux_root_file "$file" 0640 true
        case "$diagnosis_result" in
            GOOD) checked=$((checked + 1)) ;;
            VULNERABLE) checked=$((checked + 1)); failed=$((failed + 1)) ;;
            *) unknown=$((unknown + 1)) ;;
        esac
        evidence+="${command_result:-$file 조회 불가}"$'\n'
    done
    # 판단기준은 /etc/(r)syslog.conf만 다루므로 포함 파일은 참고로만 표시한다.
    for file in ${ciip_rsyslog_includes[@]+"${ciip_rsyslog_includes[@]}"}; do
        audit_linux_root_file "$file" 0640 true
        while IFS= read -r line; do
            evidence+="$line (포함 파일, 판정 제외)"$'\n'
        done <<< "${command_result:-$file 조회 불가}"
    done
    [[ "$ciip_rsyslog_unknown" != true ]] || unknown=$((unknown+1))
    evidence+="$ciip_rsyslog_evidence"

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="설정 파일 또는 실제 사용 범위가 미확인입니다. 수집 근거의 누락·오류·접근 범위를 확인하세요."
    command_result="${evidence%$'\n'}"
    if [[ -z "$evidence" ]]; then
        command_result="- 기본 경로에서 확인된 설정 파일: 0개"
        # 근거가 비어 있으면 root로 프로세스를 모두 읽었고 syslog 데몬이 실행 중이 아니다. 실행 파일까지 없을 때만 해당 없음이다.
        local dir name binaries="" absent=true
        for dir in /sbin /usr/sbin /usr/local/sbin /bin /usr/bin /usr/local/bin /opt/syslog-ng/sbin; do
            [[ -e "$dir" || -L "$dir" ]] || continue
            [[ -d "$dir" && -r "$dir" && -x "$dir" ]] || absent=false
            for name in rsyslogd syslogd syslog-ng; do
                [[ ! -e "$dir/$name" && ! -L "$dir/$name" ]] || binaries+=" $dir/$name"
            done
        done
        ! LC_ALL=C grep -qx busybox /proc/[0-9]*/comm 2>/dev/null || absent=false
        if [[ -n "$binaries" ]]; then
            command_result+=$'\n'"- 로그 데몬 실행 파일:$binaries (실행 중 아님)"
        elif [[ "$absent" == true ]]; then
            diagnosis_result="N/A"
            status="N/A"
            inspection_summary="기본 설정 파일이 없고 rsyslogd·syslogd·syslog-ng가 설치되거나 실행되지 않아 해당 없음입니다."
            command_result+=$'\n- rsyslogd·syslogd·syslog-ng: 표준 경로의 실행 파일과 실행 중인 프로세스 없음'
        else
            command_result+=$'\n- rsyslogd·syslogd·syslog-ng: 설치 여부 확인 불가'
        fi
    fi
    command_result+=$'\n- 확인 범위: /etc/syslog.conf 및 /etc/rsyslog.conf와 rsyslogd가 사용하는 설정 파일 (포함 파일은 판정 제외)'
    if (( failed > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="root·bin·sys 소유 또는 0640 권한 기준을 충족하지 않는 설정 파일이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="설정 파일이 소유자·권한 기준을 충족합니다. 포함 파일은 참고로 표시하며 판정하지 않습니다."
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
