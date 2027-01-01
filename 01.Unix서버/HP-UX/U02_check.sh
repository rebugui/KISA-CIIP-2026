#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-02
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호 복잡성 설정 및 최소/최대 사용 기간 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-02"
ITEM_NAME="비밀번호 관리 정책 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 비밀번호 복잡성과 주기적 변경을 통해 시스템 보안을 강화하기 위함"
GUIDELINE_THREAT="비밀번호 관련 정책이 설정되지 않을 경우, 비인가자의 각종 공격(무차별 대입 공격, 사전 대입 공격 등)에 의해 비밀번호가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 관리 정책이 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 관리 정책이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="root 계정을 포함한 사용자 계정의 비밀번호를 영문, 숫자, 특수 문자를 포함하여 최소 8 자리 이상 및 최소 사용 기간 1일, 최대 사용 기간 90일, 최근 비밀번호 기억 4회 이상으로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {

    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""

    # 진단 로직 구현
    # 1) HP-UX PAM 설정 확인 (/etc/pam.d/passwd)
    # 2) /etc/default/security의 비밀번호 복잡성 설정 확인

    local is_secure=false
    local pam_state=missing pam_text="" pam_reason=""
    local complexity_ok=false
    local age_ok=false

    # Raw command outputs
    local pam_output=""
    local security_output=""
    local newline=$'\n'

    # ============================================================================
    # 1) HP-UX PAM 설정 확인
    # ============================================================================
    local pam_file="/etc/pam.d/passwd"
    local config_details=""

    if [ -e "$pam_file" ]; then
        # 주석을 뺀 password 줄의 모듈만 적용 근거로 본다.
        if ! pam_text=$(command_exec cat -- "$pam_file" 2>/dev/null) || ! pam_output=$(awk '
            line == "" && /^[[:space:]]*#/ { next }
            {
                raw=raw "\n" $0
                line=line $0
                if (line ~ /\\$/) { sub(/\\$/, " ", line); next }
                text=line; line=""
                shown=raw; raw=""
                sub(/[[:space:]]#.*/, "", text)
                count=split(text, field, " ")
                if (tolower(field[1]) != "password") next
                rows=rows shown
                at=3
                if (field[2] ~ /^\[/) { at=2; while (at < count && field[at] !~ /\]$/) at++; at++ }
                if (tolower(field[2]) ~ /^(include|substack)$/) delegated=1
                else if (field[at] ~ /pam_unix[.]so/) unix=1
                else if (field[at] ~ /pam_hpsec[.]so/) hpsec=1
                else other=1
            }
            END {
                print (unix ? "pam_unix.so" : hpsec ? "pam_hpsec.so" : delegated ? "delegated" : other ? "other" : "none") rows
            }
        ' <<< "$pam_text"); then
            pam_state=unread
            pam_output="확인 불가 (조회 실패)"
        else
            pam_state="${pam_output%%$'\n'*}"
            pam_output="${pam_output#"$pam_state"}"
            pam_output="${pam_output#$'\n'}"
        fi
    elif [ -d "${pam_file%/*}" ] && [ ! -x "${pam_file%/*}" ]; then
        pam_state=unread
        pam_output="확인 불가 (상위 폴더 접근 거부)"
    else
        # 원본 ls -l 출력 저장 (파일 존재 여부 확인)
        pam_output=$(command_exec ls -l "$pam_file" 2>/dev/null || echo "파일 없음")
    fi
    case "$pam_state" in
        missing) config_details="[PAM 모듈] /etc/pam.d/passwd 파일 없음" ;;
        unread)
            config_details="[PAM 모듈] 확인 불가"
            pam_reason="/etc/pam.d/passwd를 읽지 못해"
            ;;
        none)
            config_details="[PAM 모듈] password 설정 줄 없음"
            pam_reason="/etc/pam.d/passwd에 password 설정 줄이 없어"
            pam_output="password 설정 줄 없음"
            ;;
        delegated)
            config_details="[PAM 모듈] 다른 파일을 불러와 확인 불가"
            pam_reason="/etc/pam.d/passwd의 password 설정이 다른 파일을 불러와"
            ;;
        other) pam_output+="${newline}pam_unix.so 또는 pam_hpsec.so 없음" ;;
        *) config_details="[PAM 모듈] ${pam_state} 확인됨" ;;
    esac

    # ============================================================================
    # 2) HP-UX 비밀번호 정책 확인 (/etc/default/security)
    # ============================================================================
    local security_file="/etc/default/security"

    if [ -f "$security_file" ]; then
        local grep_rc=0
        security_output=$(command_exec grep -E '^[[:space:]]*(MIN_PASSWORD_LENGTH|PASSWORD_HISTORY_DEPTH|HISTORY|PASSWORD_M(IN|AX)(_WEEKS|DAYS)|PASSWORD_MIN_(DIGIT|SPECIAL|UPPER_CASE|LOWER_CASE)_CHARS)[[:space:]]*=' "$security_file" 2>/dev/null) || grep_rc=$?
        if (( grep_rc == 1 )); then
            security_output="관련 설정 없음"
        elif (( grep_rc > 1 )); then
            security_output="확인 불가 (설정 조회 실패)"
        fi
        # 이력 및 사용 기간의 대체 키도 단위를 바꾸지 않고 표시한다.
        if (( grep_rc > 1 )); then
            config_details+=" | [보안 정책] 확인 불가 (설정 조회 실패)"
        else
            local min_password_length="" password_history_depth="" password_max_weeks="" password_min_weeks=""
            local key value history="" maxdays="" mindays=""
            while IFS='=' read -r key value; do
                # 판정과 같은 값만 요약에 쓴다. 주석을 포함한 원문은 현황에 남는다.
                value="${value%%#*}"
                value="${value//[[:space:]]/}"
                case "${key//[[:space:]]/}" in
                    MIN_PASSWORD_LENGTH) min_password_length="$value" ;;
                    HISTORY) history="$value" ;;
                    PASSWORD_MAXDAYS) maxdays="$value" ;;
                    PASSWORD_MINDAYS) mindays="$value" ;;
                    PASSWORD_HISTORY_DEPTH) password_history_depth="$value" ;;
                    PASSWORD_MAX_WEEKS) password_max_weeks="$value" ;;
                    PASSWORD_MIN_WEEKS) password_min_weeks="$value" ;;
                esac
            done <<< "$security_output"
            config_details="${config_details} | [복잡성] MIN_PASSWORD_LENGTH=${min_password_length:-미설정}, "
            if [[ -n "$password_history_depth" || -z "$history" ]]; then
                config_details+="PASSWORD_HISTORY_DEPTH=${password_history_depth:-미설정}"
                [[ -z "$history" ]] || config_details+=", "
            fi
            [[ -z "$history" ]] || config_details+="HISTORY=$history"
            config_details+=" | [사용 기간] "
            if [[ -n "$password_max_weeks" || -z "$maxdays" ]]; then
                config_details+="PASSWORD_MAX_WEEKS=${password_max_weeks:-미설정}, "
            fi
            [[ -z "$maxdays" ]] || config_details+="PASSWORD_MAXDAYS=$maxdays, "
            if [[ -n "$password_min_weeks" || -z "$mindays" ]]; then
                config_details+="PASSWORD_MIN_WEEKS=${password_min_weeks:-미설정}"
                [[ -z "$mindays" ]] || config_details+=", "
            fi
            [[ -z "$mindays" ]] || config_details+="PASSWORD_MINDAYS=$mindays"
        fi

        # 판정: MIN_PASSWORD_LENGTH >= 8
        # 주: HP-UX는 주(week) 단위로 사용 기간을 관리
        local policy=""
        if ! policy=$(command_exec LC_ALL=C awk '
                /^[[:space:]]*#/ { next }
                index($0, "=") {
                    key=substr($0, 1, index($0, "=") - 1); value=substr($0, index($0, "=") + 1)
                    sub(/#.*/, "", value); gsub(/[[:space:]]/, "", key); gsub(/[[:space:]]/, "", value); v[key]=value
                }
                function check(key, low, high, required) {
                    if (!(key in v)) { if (required) bad=1; return }
                    if (v[key] !~ /^-?[0-9]+$/) unknown=1
                    else if (v[key]+0 < low || v[key]+0 > high) bad=1
                }
                END {
                    check("MIN_PASSWORD_LENGTH", 8, 99999, 1)
                    check("PASSWORD_MIN_DIGIT_CHARS", 1, 99999, 1)
                    check("PASSWORD_MIN_SPECIAL_CHARS", 1, 99999, 1)
                    upper="PASSWORD_MIN_UPPER_CASE_CHARS"; lower="PASSWORD_MIN_LOWER_CASE_CHARS"
                    if ((upper in v && v[upper] !~ /^[0-9]+$/) || (lower in v && v[lower] !~ /^[0-9]+$/)) unknown=1
                    else if (v[upper] + v[lower] < 1) bad=1
                    check("PASSWORD_HISTORY_DEPTH", 4, 99999, 0)
                    check("HISTORY", 4, 99999, 0)
                    check("PASSWORD_MAXDAYS", 1, 90, !("PASSWORD_MAX_WEEKS" in v))
                    check("PASSWORD_MAX_WEEKS", 1, 13, 0)
                    check("PASSWORD_MINDAYS", 1, 99999, !("PASSWORD_MIN_WEEKS" in v))
                    check("PASSWORD_MIN_WEEKS", 1, 99999, 0)
                    history_set = ("PASSWORD_HISTORY_DEPTH" in v) || ("HISTORY" in v)
                    print (bad ? "bad" : (unknown ? "unknown" : (history_set ? "ok" : "nohistory")))
                }
            ' "$security_file" 2>/dev/null); then
            policy=unknown
        fi
        if [ "$policy" = ok ]; then
            complexity_ok=true
            age_ok=true
        fi
    else
        config_details+=" | [보안 정책] /etc/default/security 파일 없음"
        security_output=$(command_exec ls -l "$security_file" 2>/dev/null || echo "파일 없음")
    fi

    # ============================================================================
    # 최종 판정
    # ============================================================================
    # 복잡성 설정과 사용 기간 설정 모두 확인되어야 양호
    if [ "$complexity_ok" = true ] && [ "$age_ok" = true ]; then
        is_secure=true
    fi

    # PAM 설정 파일이 없으면 /etc/default/security 값으로 판정한다.
    if [ "$pam_state" = other ] || { [ "$pam_state" = missing ] && [ ! -f "$security_file" ]; }; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 복잡성 정책 미설정 (PAM 모듈 없음)"
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="비밀번호 관리 정책 적절하게 설정됨 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 관리 정책 부적절하게 설정됨 (${config_details})"
    fi

    if [ "${policy:-}" = unknown ] && [ "$diagnosis_result" = "VULNERABLE" ] && [ "$pam_state" != other ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/default/security를 읽지 못했거나 값을 정수로 해석할 수 없습니다. 설정을 직접 확인하세요."
    fi

    if [ "${policy:-}" = nohistory ] && [ "$pam_state" != other ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="비밀번호 기억 횟수(PASSWORD_HISTORY_DEPTH 또는 HISTORY 4 이상) 설정을 확인할 수 없습니다."
    fi

    # 정책 값이 기준에 미달하면 PAM 적용 여부와 관계없이 취약이다.
    if [ -n "$pam_reason" ] && [ "$diagnosis_result" != "VULNERABLE" ]; then
        if [ "$diagnosis_result" = "MANUAL" ]; then
            inspection_summary+=" ${pam_reason} 비밀번호 정책이 적용되는지도 확인해야 합니다."
        else
            inspection_summary="${pam_reason} /etc/default/security의 비밀번호 정책이 적용되는지 확인할 수 없습니다. PAM 설정을 직접 확인하세요."
        fi
        diagnosis_result="MANUAL"
        status="수동진단"
    fi

    command_result="- ${pam_file}: ${pam_output//$'\n'/$'\n'- PAM: }"
    command_result+="${newline}- ${security_file}: ${security_output//$'\n'/$'\n'- 설정: }"

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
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
