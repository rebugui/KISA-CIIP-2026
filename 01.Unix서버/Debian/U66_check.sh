#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-66
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : 정책에 따른 시스템로깅 설정
# @Description : rsyslog/syslog-ng 설정 및 로그 기록 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_linux_logging_evidence() {
    status="수동진단"
    inspection_summary="수집 증거를 조직의 로그 기록 정책과 대조해 대상 이벤트와 저장 위치를 확인하세요."
    command_result=""
    local unit file process count modified journal
    local units="" running="" rows row display path details
    local active=0 processes=0
    diagnosis_result="MANUAL"

    for unit in rsyslog syslog-ng sysklogd systemd-journald; do
        if command -v systemctl >/dev/null 2>&1 && command_exec systemctl is-active --quiet "$unit.service" 2>/dev/null; then
            active=$((active + 1))
            units+=$'\n'"  - $unit.service"
        fi
    done
    command_processes
    for file in /proc/[0-9]*/comm; do
        if { IFS= read -r process < "$file"; } 2>/dev/null; then
            case "$process" in
                rsyslogd|syslog-ng|syslogd|systemd-journal)
                    processes=$((processes + 1))
                    running+=$'\n'"  - $process ($file)" ;;
            esac
        fi
    done
    command_result="- 활성 로깅 유닛: ${active}개$units"$'\n'"- 실행 중인 로깅 프로세스: ${processes}개$running"

    for file in /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf /etc/syslog.conf \
        /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
        [[ -f "$file" ]] || continue
        ciip_display_name path "$file"
        if rows=$(command_exec awk '!/^[[:space:]]*([#;]|$)/ { print NR ": " $0 }' "$file" 2>/dev/null); then
            count=0 details=""
            while IFS= read -r row; do
                [[ -n "$row" ]] || continue
                ciip_display_name display "$row"
                details+=$'\n'"  - $path:$display"
                count=$((count + 1))
            done <<< "$rows"
            command_result+=$'\n'"- ${path} 설정: 주석 제외 ${count}줄$details"
        else
            command_result+=$'\n'"- ${path}: 확인 불가 (조회 실패)"
        fi
    done

    count=0
    for file in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure /var/log/kern.log; do
        if [[ -f "$file" && -s "$file" ]] && modified=$(command_exec stat -Lc '%y' -- "$file" 2>/dev/null); then
            count=$((count + 1))
            command_result+=$'\n'"- ${file}: 기록 있음, 마지막 변경 ${modified}"
        fi
    done
    command_result+=$'\n'"- 기록이 있는 표준 로그 파일: ${count}개"

    if command -v journalctl >/dev/null 2>&1; then
        if journal=$(command_exec LC_ALL=C journalctl --quiet --no-pager -n 1 -o json \
            --output-fields=__REALTIME_TIMESTAMP 2>/dev/null); then
            if [[ "$journal" == *'"__REALTIME_TIMESTAMP"'* ]]; then
                command_result+=$'\n'"- 저널 기록: 있음"
            else
                command_result+=$'\n'"- 저널 기록: 조회 범위에 없음"
            fi
        else
            command_result+=$'\n'"- 저널 기록: 확인 불가 (journalctl 조회 실패)"
        fi
    fi
}



ITEM_ID="U-66"
ITEM_NAME="정책에 따른 시스템로깅 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="보안 사고 발생 시 원인 파악 및 각종 침해 사실 확인을 하기 위함"
GUIDELINE_THREAT="로깅 설정이 되어 있지 않을 경우, 원인 규명이 어려우며 법적 대응을 위한 충분한 증거로 사용할 수 없는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그 기록 정책이 보안 정책에 따라 설정되어 수립되어 있으며, 로그를 남기고 있는 경우"
GUIDELINE_CRITERIA_BAD="로그 기록 정책 미수립 또는 정책에 따라 설정되어 있지 않거나, 로그를 남기고 있지 않은 경우"
GUIDELINE_REMEDIATION="로그 기록 정책을 수립하고, 정책에 따라(r)syslog.conf 파일을 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result
    audit_linux_logging_evidence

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
