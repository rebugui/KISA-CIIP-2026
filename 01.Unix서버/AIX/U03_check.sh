#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-03
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : 계정 잠금 임계값 설정
# @Description : AIX /etc/security/user loginretries 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
















ITEM_ID="U-03"
ITEM_NAME="계정 잠금 임계값 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="계정 탈취 목적의 무차별 대입 공격 시 해당 계정을 잠금으로써 인증 요청에 응답하는 리소스 낭비를 차단하고 대입 공격으로 인한 비밀번호 노출 공격을 무력화하기 위함"
GUIDELINE_THREAT="계정 잠금 임계값이 설정되어 있지 않을 경우, 비밀번호 탈취 공격(무차별 대입 공격, 사전 대입 공격, 추측 공격 등)의 인증 요청에 대해 설정된 비밀번호가 일치할 때까지 지속적으로 응답하여 해당 계정의 비밀번호가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="계정 잠금 임계값이 10회 이하의 값으로 설정된 경우"
GUIDELINE_CRITERIA_BAD="계정 잠금 임계값이 설정되어 있지 않거나, 10회 이하의 값으로 설정되지 않은 경우"
GUIDELINE_REMEDIATION="계정 잠금 임계값을 10회 이하로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    echo "===================================================================" >&2
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}" >&2
    echo "심각도: ${SEVERITY}" >&2
    echo "===================================================================" >&2
    echo "" >&2

    diagnosis_result="unknown"
    status="미진단"
    inspection_summary=""
    command_result=""

    # 진단 로직 구현
    # AIX: /etc/security/user의 loginretries 설정 확인

    local is_secure=false
    local config_details=""
    local newline=$'\n'
    local user_file="/etc/security/user"
    local lsuser_output=""
    local review_needed=""

    # 1) /etc/security/user 파일 확인 및 원본 출력 캡처
    if [ -f "$user_file" ]; then
        # loginretries 설정 추출 (default 및 사용자별 설정)
        # AIX에서 loginretries는 기본값과 사용자별 설정으로 구분됨

        # 원본 grep 출력 캡처
        command_exec grep -E "^default:|^loginretries" "$user_file" >/dev/null 2>&1 || :

        # 기본(default) 설정 확인
        # 구획별 loginretries 값을 읽는다. 출력: default값 | 최댓값·0 위반 여부
        local parsed="" read_ok=true
        parsed=$(command_exec awk '
            /^[[:space:]]*([*#]|$)/ { next }
            /^[^[:space:]=]+:/ { stanza=$1; sub(/:.*/, "", stanza); next }
            /^[[:space:]]*loginretries[[:space:]]*=/ {
                value=$0; sub(/^[^=]*=[[:space:]]*/, "", value); sub(/[[:space:]]+$/, "", value)
                if (stanza == "default") base=value
                if (value !~ /^[0-9]+$/ || value+0 < 1 || value+0 > 10) bad=bad stanza "=" value " "
            }
            END { print base "|" bad }
        ' "$user_file" 2>/dev/null) || read_ok=false
        local default_loginretries="${parsed%%|*}" bad_stanzas="${parsed#*|}" default_present=true

        # 설정이 없는 경우 AIX 기본값은 보통 3 또는 5
        if [ -z "$default_loginretries" ]; then
            default_present=false
            # AIX 시스템 기본값 확인 (lsuser 명령)
            lsuser_output=$(command_exec lsuser -a loginretries root 2>/dev/null || echo "")
            default_loginretries=$(echo "$lsuser_output" | awk -F= '{print $2}' || echo "3")
        fi

        if [ -n "$default_loginretries" ]; then
            # loginretries 값이 숫자인지 확인
            if [[ "$default_loginretries" =~ ^[0-9]+$ ]]; then
                if [ "$default_loginretries" -ge 1 ] && [ "$default_loginretries" -le 10 ]; then
                    is_secure=true
                    config_details="loginretries=${default_loginretries}"
                elif [ "$default_loginretries" -eq 0 ]; then
                    config_details="loginretries=${default_loginretries} (계정 잠금 없음)"
                else
                    config_details="loginretries=${default_loginretries} (기준 10회 초과)"
                fi
            else
                config_details="loginretries 설정값이 숫자가 아님: ${default_loginretries}"
            fi
        else
            config_details="loginretries 설정 없음"
        fi

        # 사용자별 설정 확인 (예외 사항 체크)
        local user_sections=$(command_exec grep -n "^[a-z_]*:" "$user_file" 2>/dev/null | grep -v "^default:" || echo "")

        if [ -n "$bad_stanzas" ]; then
            is_secure=false
            config_details="${config_details}, 기준(1~10회) 밖 구획: ${bad_stanzas}"
        elif [ "$read_ok" = false ]; then
            review_needed="/etc/security/user 조회 실패"
        elif [ "$is_secure" = true ] && [ "$default_present" = false ]; then
            review_needed="default 구획에 loginretries가 없어 개별 설정이 없는 계정의 유효값 확인 필요"
        fi

        if [ -n "$user_sections" ]; then
            config_details="${config_details}, 사용자별 설정 확인됨"
        fi

        command_result="- 점검 대상: $user_file"
        if [[ "$read_ok" = false ]]; then
            command_result+="${newline}- 기본 loginretries: 조회 불가"
        elif [[ "$default_present" = false ]]; then
            command_result+="${newline}- 기본 loginretries: 설정 없음"
        else
            command_result+="${newline}- 기본 loginretries: $default_loginretries"
        fi
        if [[ "$default_present" = false ]]; then
            command_result+="${newline}- root loginretries: ${default_loginretries:-확인 불가}"
        fi
        [[ -z "$bad_stanzas" ]] || command_result+="${newline}- 기준 밖 구획: ${bad_stanzas% }"
    else
        config_details="/etc/security/user 파일 없음"
        review_needed="/etc/security/user가 없거나 접근할 수 없어 값을 확인하지 못함"
        command_result="- $user_file: 파일 없음 또는 접근 불가"
        command_none "$user_file 경로에서 일반 파일을 확인하지 못함"
    fi

    # 최종 판정
    if [ -n "$review_needed" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="${review_needed} (${config_details})"
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="계정 잠금 임계값 적절 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="계정 잠금 임계값 미설치 또는 부적절 (${config_details})"
    fi

    echo "" >&2
  #  echo "진단 결과: ${status}" >&2
  # echo "판정: ${diagnosis_result}" >&2
  # echo "설명: ${inspection_summary}" >&2
    echo "" >&2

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
