#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-14
# @Category    : UNIX > 2. 파일 및 디렉토리 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : root 홈, 패스 디렉터리 권한 및 패스 설정
# @Description : root 계정의 PATH 환경변수에 “.”(마침표)이 포함 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

U14_SESSION_PATH="${CIIP_U14_SESSION_PATH-${PATH-}}"
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_session_timeout.sh"
command_log_start

ITEM_ID="U-14"
ITEM_NAME="root 홈, 패스 디렉터리 권한 및 패스 설정"
SEVERITY="(상)"

# 가이드라인 정보
GUIDELINE_PURPOSE="비인가자가 불법적으로 생성한 디렉터리 및 명령어를 우선으로 실행되지 않도록 설정하기 위함"
GUIDELINE_THREAT="root 계정의 PATH 환경 변수에 정상적인 관리자 명령어(ls, mv, cp 등)의 디렉터리 경로보다 현재 디렉터리를 지칭하는 '.' 표시가 우선하면 현재 디렉터리에 변조된 명령어를 삽입하여 관리자 명령어 입력 시 악의적인 기능이 실행될 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="PATH 환경 변수에'.'이 맨 앞이나 중간에 포함되지 않은 경우"
GUIDELINE_CRITERIA_BAD="PATH 환경 변수에'.'이 맨 앞이나 중간에 포함된 경우"
GUIDELINE_REMEDIATION="root 계정의 환경 설정 파일(/.profile, /.bashrc 등)과 시스템 환경 설정 파일(/etc/profile 등)에 설정된 PATH 환경 변수에서 현재 디렉터리를 나타내는'.'을 PATH 환경 변수의 마지막으로 이동하도록 설정 ※ /etc/profile 파일,root 계정, 일반 사용자 계정의 환경 설정 파일을 순차적으로 검색하여 확인"

diagnose() {
    local status="양호"
    diagnosis_result="GOOD"
    local inspection_summary="PATH 설정이 적절합니다."
    local command_result=""

    # 1. 실제 데이터 추출
    command_none "스크립트 시작 시 받은 PATH 값을 셸 조건식으로만 검사함"
    local current_path="$U14_SESSION_PATH"

    # 2. 판정 로직: 맨 앞(.) 또는 중간(:.:) 확인
    if [[ -z "$current_path" ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="root의 PATH를 확인할 수 없습니다. 관리자 로그인 환경에서 실행하세요."
    elif [[ "$current_path" =~ ^\.(/+\.?)*$ || "$current_path" == :* ||
            "$current_path" =~ (^|:)\.(/+\.?)*: || "$current_path" == *::* ]]; then
        status="취약"
        diagnosis_result="VULNERABLE"
        inspection_summary="PATH 환경변수에 '.' 이 맨 앞이나 중간에 포함되어 있습니다."
    elif [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="sudo로 실행되어 확인한 PATH가 root 로그인 PATH와 다를 수 있습니다. root 로그인 환경의 PATH를 확인하세요. su - 로 root 로그인 셸에서 다시 실행하세요."
    fi

    # 세션에 반영되지 않은 설정 파일의 PATH는 적용 여부를 확인하게 한다.
    local path_dot_rows path_dot_unread path_uncertain
    linux_path_dot_files
    if [[ -n "$path_dot_rows" && "$diagnosis_result" != VULNERABLE ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="root 로그인 설정 파일의 PATH 앞이나 중간에 현재 디렉터리 요소가 있습니다. root 로그인 PATH에 적용되는지 확인하세요."
    elif [[ -n "$path_uncertain" && "$diagnosis_result" == GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="root 로그인 설정에서 실제 적용되는 PATH를 확인하세요."
    elif [[ -n "$path_dot_unread" && "$diagnosis_result" == GOOD ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="root 로그인 설정 파일을 읽지 못했습니다. 파일의 PATH 설정을 확인하세요."
    fi

    # 3. command_result에 실제 PATH 전체 기록
    command_result="- 세션 PATH: ${current_path:-확인 불가 (빈 값)}"
    if [[ -n "${CIIP_U14_SESSION_PATH+x}" ]]; then
        command_result+=$'\n- 확인 범위: CIIP_U14_SESSION_PATH로 지정한 값, root 로그인 설정 파일'
    elif [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
        command_result+=$'\n- 확인 범위: sudo 실행 세션, root 로그인 설정 파일'
    else
        command_result+=$'\n- 확인 범위: 실행 세션, root 로그인 설정 파일'
    fi

    command_result+=$'\n'"- 설정 파일의 앞·중간 현재 디렉터리 요소: ${path_dot_rows:-없음}"
    [[ -z "$path_dot_unread" ]] || command_result+=$'\n'"- 읽지 못한 설정 파일: $path_dot_unread"
    [[ -z "$path_uncertain" ]] || command_result+=$'\n'"- PATH 적용 확인 필요:$path_uncertain"

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check files 'root 로그인 세션의 실제 PATH와 root용 프로필을 확인하세요.' \
            /etc/profile /root /root/.bash_profile /root/.bashrc
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
