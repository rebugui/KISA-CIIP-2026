#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : U-14
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : root 홈, 패스 디렉터리 권한 및 패스 설정
# @Description : root PATH 확인 (. 포함 여부)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# The audited PATH is evidence. Use standard system directories for the audit itself.
U14_SESSION_PATH="${CIIP_U14_SESSION_PATH-${PATH-}}"
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fi

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
source "${SCRIPT_DIR}/lib/linux_session_timeout.sh"
command_log_start

ITEM_ID="U-14"
ITEM_NAME="root 홈, 패스 디렉터리 권한 및 패스 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="비인가자가 불법적으로 생성한 디렉터리 및 명령어를 우선으로 실행되지 않도록 설정하기 위함"
GUIDELINE_THREAT="root 계정의 PATH 환경 변수에 정상적인 관리자 명령어(ls, mv, cp 등)의 디렉터리 경로보다 현재 디렉터리를 지칭하는 '.' 표시가 우선하면 현재 디렉터리에 변조된 명령어를 삽입하여 관리자 명령어 입력 시 악의적인 기능이 실행될 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="PATH 환경 변수에'.'이 맨 앞이나 중간에 포함되지 않은 경우"
GUIDELINE_CRITERIA_BAD="PATH 환경 변수에'.'이 맨 앞이나 중간에 포함된 경우"
GUIDELINE_REMEDIATION="root 계정의 환경 설정 파일(/.profile, /.bashrc 등)과 시스템 환경 설정 파일(/etc/profile 등)에 설정된 PATH 환경 변수에서 현재 디렉터리를 나타내는'.'을 PATH 환경 변수의 마지막으로 이동하도록 설정 ※ /etc/profile 파일,root 계정, 일반 사용자 계정의 환경 설정 파일을 순차적으로 검색하여 확인"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result="" session="점검을 시작한 root 세션"
    local newline=$'\n'

    # 진단 로직 구현
    # root PATH 확인 (. 포함 여부)

    local path_has_dot=false
    local path_issues="" positions=""
    local root_home_perms=""
    local path_dirs_issues=""

    # 1) root 계정의 PATH 환경변수 확인
    # /root/.bashrc, /root/.profile, /etc/profile 등에서 PATH 설정 확인
    local root_path=""

    local path_entries=()
    if (( EUID == 0 )); then
        root_path="$U14_SESSION_PATH"
        if [[ -n "$root_path" ]]; then
            IFS=: read -r -a path_entries <<< "${root_path}:sentinel"
            local index
            # A lone entry is still first. In a longer PATH, skip only the trailing entry.
            for ((index=0; index == 0 || index < ${#path_entries[@]}-2; index++)); do
                if [[ -z "${path_entries[index]}" || "${path_entries[index]}" =~ ^\.(/+\.?)*$ ]]; then
                    path_has_dot=true
                    path_issues="PATH 앞 또는 중간에 현재 디렉터리 요소 존재"
                    positions+="${positions:+, }$((index + 1))번째"
                fi
            done
        fi
    fi

    command_none "점검 시작 시 받은 PATH만 검사했고 /root 디렉터리가 없음"

    # 2) root 홈 디렉토리 권한 확인
    local root_home="/root"
    if [ -d "$root_home" ]; then
        local home_perms=$(command_exec stat -c "%a" "$root_home" 2>/dev/null)
        local home_owner=$(command_exec stat -c "%U:%G" "$root_home" 2>/dev/null)

        # root 홈 디렉토리는 root만 접근 가능해야 함 (700, 750 권장)
        if [ "$home_owner" = "root:root" ]; then
            if [ "$home_perms" = "700" ] || [ "$home_perms" = "750" ]; then
                root_home_perms="${home_perms} ${home_owner} (권장 권한 충족)"
            else
                root_home_perms="${home_perms} ${home_owner} (700 또는 750 권장)"
            fi
        else
            root_home_perms="소유자 ${home_owner} (root:root 아님)"
        fi
    else
        root_home_perms="디렉터리 없음"
    fi

    # 3) PATH에 포함된 디렉토리 권한 확인 (쓰기 권한 있는지)
    if [ -n "$root_path" ]; then
        local path_dir dir_perms
        for path_dir in "${path_entries[@]:0:${#path_entries[@]}-1}"; do
            if [[ "$path_dir" == /* && -d "$path_dir" ]] &&
               dir_perms="$(command_exec /usr/bin/stat -Lc '%a' -- "$path_dir" 2>/dev/null)" &&
               [[ "$dir_perms" =~ ^[0-7]{3,4}$ ]] &&
               (( (8#$dir_perms & 0002) != 0 )); then
                path_dirs_issues+="${path_dir} 권한 ${dir_perms} (기타 사용자 쓰기 가능), "
            fi
        done
    fi

    # 최종 판정

    if [[ -z "$root_path" ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="root의 PATH를 확인할 수 없습니다. 관리자 로그인 환경에서 실행하세요."
        command_result="- 세션 PATH: 확인 불가 (root 세션이 아니거나 PATH가 비어 있음)"
        session="root 세션 PATH 확인 불가"
    elif [ "$path_has_dot" = true ]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="root PATH에 현재 디렉토리(.) 포함: ${path_issues%, }"
        command_result="- 세션 PATH: ${path_issues%, }"
    elif [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="sudo로 실행되어 확인한 PATH가 root 로그인 PATH와 다를 수 있습니다. root 로그인 환경의 PATH를 확인하세요. su - 로 root 로그인 셸에서 다시 실행하세요."
        session="점검을 시작한 sudo 세션 (root 로그인 PATH는 확인하지 않음)"
        command_result="- 세션 PATH: 앞·중간에 현재 디렉터리 요소 없음"
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="root PATH의 앞이나 중간에 현재 디렉터리 요소가 없습니다."
        command_result="- 세션 PATH: 앞·중간에 현재 디렉터리 요소 없음"
    fi
    if [[ -n "$root_path" ]]; then
        local display
        ciip_display_name display "$root_path"
        command_result+="${newline}- 검사한 PATH: $display"
        if [[ "$root_path" == *$'\n'* ]]; then
            command_result+="${newline}- PATH 판정 범위: 첫 줄에서 읽은 요소만 확인 (개행 이후 미확인)"
        fi
        if [[ -n "$positions" ]]; then
            command_result+="${newline}- 현재 디렉터리 위치: $positions"
        fi
        if [[ -n "${CIIP_U14_SESSION_PATH+x}" ]]; then
            session="CIIP_U14_SESSION_PATH로 전달된 값"
        fi
    fi
    if (( EUID == 0 )); then
        # 세션에 반영되지 않은 설정 파일의 PATH는 적용 여부를 확인하게 한다.
        local path_dot_rows path_dot_unread path_uncertain
        linux_path_dot_files
        command_result+="${newline}- 설정 파일의 앞·중간 현재 디렉터리 요소: ${path_dot_rows:-없음}"
        [[ -z "$path_dot_unread" ]] || command_result+="${newline}- 읽지 못한 설정 파일: $path_dot_unread"
        [[ -z "$path_uncertain" ]] || command_result+="${newline}- PATH 적용 확인 필요:$path_uncertain"
        session+=", root 로그인 설정 파일"
        if [[ -n "$path_dot_rows" && "$path_has_dot" == false ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="root 로그인 설정 파일의 PATH 앞이나 중간에 현재 디렉터리 요소가 있습니다. root 로그인 PATH에 적용되는지 확인하세요."
        elif [[ -n "$path_uncertain" && "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="root 로그인 설정에서 실제 적용되는 PATH를 확인하세요."
        elif [[ -n "$path_dot_unread" && "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="root 로그인 설정 파일을 읽지 못했습니다. 파일의 PATH 설정을 확인하세요."
        fi
    else
        session+=" (설정 파일은 확인하지 않음)"
    fi
    command_result+="${newline}- /root 권한(참고, 판정 제외): ${root_home_perms}"
    if [[ -n "$path_dirs_issues" ]]; then
        command_result+="${newline}- PATH 디렉터리 권한(참고, 판정 제외): ${path_dirs_issues%, }"
    fi
    command_result+="${newline}- 확인 범위: ${session}"

    # echo ""
    # echo "진단 결과: ${status}"
    # echo "판정: ${diagnosis_result}"
    # echo "설명: ${inspection_summary}"
    # echo ""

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
