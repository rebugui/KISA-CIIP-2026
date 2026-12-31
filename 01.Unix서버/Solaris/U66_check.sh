#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-66
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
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

audit_unix_smf_logging_state() {
    local inventory state fmri extra recognized=0 active=0 disabled=0
    if inventory=$(command_exec LC_ALL=C svcs -H -o state,fmri svc:/system/system-log 2>/dev/null); then
        while read -r state fmri extra; do
            [[ -z "$extra" ]] || continue
            case "$fmri" in
                svc:/system/system-log:default|svc:/system/system-log:rsyslog) ;;
                *) continue ;;
            esac
            case "$state" in
                online|degraded) active=$((active + 1)) ;;
                disabled) disabled=$((disabled + 1)) ;;
                offline|maintenance|uninitialized|legacy_run) ;;
                *) continue ;;
            esac
            recognized=$((recognized + 1))
            command_result+="- $fmri: $state"$'\n'
        done <<< "$inventory"
    fi
    if (( recognized == 0 )); then
        if command -v svcs >/dev/null 2>&1; then
            command_result+="- 로깅 SMF 상태: 조회 불가"$'\n'
        else
            command_result+="- svcs: 명령 없음"$'\n'
        fi
    else
        command_result+="- 활성 로깅 서비스: ${active}건"$'\n'
        command_result+="- 비활성 로깅 서비스: ${disabled}건"$'\n'
    fi
}

audit_unix_src_logging_state() {
    local service result recognized=0
    for service in syslogd rsyslogd; do
        if result=$(command_exec LC_ALL=C lssrc -s "$service" 2>/dev/null | awk -v name="$service" '
            $1 == name && $NF == "active" { active=1 }
            $1 == name && $NF == "inoperative" { inactive=1 }
            END { if (active) print "active"; else if (inactive) print "inoperative" }
        ') && [[ -n "$result" ]]; then
            recognized=$((recognized + 1))
            command_result+="- $service: $result"$'\n'
        fi
    done
    if (( recognized == 0 )); then
        command_result+="- 로깅 SRC 상태: 조회 불가"$'\n'
    fi
}

audit_unix_logging_processes() {
    local processes
    if processes=$(command_exec LC_ALL=C ps -e -o comm 2>/dev/null | awk '
        NR > 1 {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            if (name ~ /^(syslogd|rsyslogd|syslog-ng)$/) count++
        }
        END { if (!seen) exit 1; print count+0 }
    '); then
        command_result+="- 표준 로깅 프로세스: ${processes}개"$'\n'
    else
        command_result+="- 로깅 프로세스: 조회 불가"$'\n'
    fi
}

audit_unix_logging_evidence() {
    local platform="$1" config="$2" logs="$3" adm="$4" file lines display recorded=0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="수집한 서비스 상태와 로그 메타데이터를 기관의 로깅 정책 및 실제 기록과 대조하세요."
    command_result=""
    case "$platform" in
        Solaris)
            audit_unix_smf_logging_state
            ;;
        AIX)
            audit_unix_src_logging_state
            audit_unix_logging_processes
            ;;
        HP-UX)
            audit_unix_logging_processes
            ;;
    esac

    for file in "$config/syslog.conf" "$config/rsyslog.conf" "$config"/rsyslog.d/*.conf \
                "$config/syslog-ng/syslog-ng.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        ciip_display_name display "$file"
        if [[ -f "$file" ]] &&
           lines=$(command_exec awk '
               !/^[[:space:]]*([#;]|$)/ {
                   n++
                   if ($1 ~ /^[[:alnum:]_*,.;!=-]+$/ && $1 ~ /[.]/ && NF>=2) {
                       dest=$2
                       if (dest !~ /^-?\/[[:alnum:]_./-]+$/ &&
                           dest !~ /^@@?[[:alnum:]_.:-]+$/ &&
                           dest !~ /^([*]|[[:alnum:]_,.-]+)$/) dest="상세 생략"
                       print "  -", NR "행", $1, dest
                   } else print "  -", NR "행 설정 형식 확인 필요"
               }
               END { print n+0 }
           ' "$file" 2>/dev/null); then
            command_result+="- $display: 주석 제외 설정 줄 ${lines##*$'\n'}개"$'\n'
            if [[ "$lines" == *$'\n'* ]]; then command_result+="${lines%$'\n'*}"$'\n'; fi
        else
            command_result+="- $display: 조회 불가"$'\n'
        fi
    done
    for file in "$adm/messages" "$adm/syslog/syslog.log" "$adm/syslog/mail.log" "$logs/syslog" \
                "$logs/syslog.log" "$logs/messages" "$logs/auth.log" "$logs/secure" \
                "$logs/kern.log" "$logs/mail.log" "$logs/cron.log"; do
        if [[ -f "$file" && -s "$file" ]]; then
            recorded=$((recorded + 1))
            command_result+="- $file: 비어 있지 않음"$'\n'
        fi
    done
    command_result+="- 비어 있지 않은 표준 로그 파일: ${recorded}개"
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
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_unix_logging_evidence Solaris /etc /var/log /var/adm

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_log_rules /etc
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
