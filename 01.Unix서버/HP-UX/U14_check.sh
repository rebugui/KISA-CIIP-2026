#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-14
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : root 홈, 패스 디렉터리 권한 및 패스 설정
# @Description : root PATH 확인 (. 포함 여부)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

U14_SESSION_PATH="${CIIP_U14_SESSION_PATH-${PATH-}}"

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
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
    local root_path="" status="수동진단"
    local inspection_summary="root의 PATH를 확인할 수 없습니다. 관리자 로그인 환경에서 실행하세요."
    local command_result="- 현재 PATH: 확인 불가 (root 세션의 PATH가 필요함)" path_dir metadata
    local path_entries=()
    diagnosis_result="MANUAL"

    if (( EUID == 0 )); then
        root_path="$U14_SESSION_PATH"
    fi
    if [[ -n "$root_path" ]]; then
        command_result="- 현재 PATH: ${root_path}"
        if [[ "$root_path" == "." || "$root_path" == :* || "$root_path" == .:* ||
              "$root_path" == *:.:* || "$root_path" == *::* ||
              "$root_path" == "./" || "$root_path" == ./:* || "$root_path" == *:./:* ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="root PATH의 앞이나 중간에 현재 디렉터리 요소가 있습니다."
        else
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="root PATH의 앞이나 중간에 현재 디렉터리 요소가 없습니다."
        fi

        if [[ -d /root ]] && metadata=$(command_exec LC_ALL=C ls -ld /root 2>/dev/null); then
            command_result+=$'\n'"- root 홈: ${metadata}"
        fi
        IFS=: read -r -a path_entries <<< "${root_path}:sentinel"
        for path_dir in "${path_entries[@]}"; do
            if [[ "$path_dir" == /* && -d "$path_dir" ]] &&
               metadata=$(command_exec LC_ALL=C ls -ldL "$path_dir" 2>/dev/null) &&
               [[ "${metadata:8:1}" == w ]]; then
                command_result+=$'\n'"- 기타 사용자 쓰기 가능: ${path_dir} (${metadata%% *})"
            fi
        done
    fi

    # 세션 PATH 외에 root 로그인 환경설정 파일의 PATH 대입도 확인한다.
    if [[ "$diagnosis_result" != VULNERABLE ]]; then
        local root_row="" root_home="/" root_shell="" startup_file found="" bad_files="" unread=""
        root_row=$(command_exec awk -F: '$1 == "root" { print $6 ":" $7; exit }' /etc/passwd 2>/dev/null || true)
        [[ -z "$root_row" ]] || { root_home="${root_row%%:*}"; root_shell="${root_row#*:}"; }
        root_home="${root_home%/}"
        local startup_files=(/etc/profile /etc/environment "${root_home}/.profile" "${root_home}/.kshrc" "${root_home}/.bash_profile" "${root_home}/.bashrc")
        [[ "$root_shell" != *csh ]] || startup_files+=(/etc/csh.cshrc /etc/csh.login /etc/.login "${root_home}/.cshrc" "${root_home}/.login")
        for startup_file in "${startup_files[@]}"; do
            [[ -e "$startup_file" ]] || continue
            if [[ ! -r "$startup_file" ]] || ! found=$(command_exec awk '
                { sub(/(^|[[:space:]])#.*/, "") }
                {
                    count=split($0, part, ";")
                    for (k=1; k<=count; k++) {
                        line=part[k]
                        sub(/^[[:space:]]+/, "", line)
                        if (line ~ /^(export[[:space:]]+)?PATH=/) sub(/^[^=]*=/, "", line)
                        else if (line ~ /^setenv[[:space:]]+PATH[[:space:]]/) sub(/^setenv[[:space:]]+PATH[[:space:]]+/, "", line)
                        else if (line ~ /^set[[:space:]]+path[[:space:]]*=/) {
                            sub(/^[^=]*=[[:space:]]*[(]?[[:space:]]*/, "", line)
                            sub(/[[:space:]]*[)].*/, "", line)
                            gsub(/[[:space:]]+/, ":", line)
                        } else continue
                        gsub(/["\047]/, "", line)
                        if (line !~ /^[(]/) sub(/[[:space:]].*/, "", line)
                        n=split(line, element, ":")
                        for (i=1; i<n; i++) if (element[i] == "" || element[i] == "." || element[i] == "./") { print NR; exit }
                    }
                }
            ' "$startup_file" 2>/dev/null); then
                unread+="$startup_file "
            elif [[ -n "$found" ]]; then
                bad_files+="$startup_file(${found}행) "
                local assignments
                assignments=$(command_exec grep -E 'PATH|set[[:space:]]+path' "$startup_file" 2>/dev/null || true)
                [[ -z "$assignments" ]] || command_result+=$'\n'"- $startup_file: ${assignments//$'\n'/$'\n'- 설정: }"
            fi
        done
        if [[ -n "$bad_files" ]]; then
            # 세션에 반영되지 않은 설정 파일의 PATH는 적용 여부를 확인하게 한다.
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="root 환경설정 파일의 PATH 앞이나 중간에 현재 디렉터리 요소가 있습니다: ${bad_files% }. root 로그인 PATH에 적용되는지 확인하세요."
            command_result+=$'\n'"- 현재 디렉터리를 우선하는 환경설정 파일: ${bad_files% }"
        elif [[ -n "$unread" && "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="root 환경설정 파일을 읽지 못했습니다: ${unread% }"
            command_result+=$'\n'"- 읽기 불가: ${unread% }"
        fi
    fi
    command_none "root 로그인 환경과 조회 가능한 경로가 없음"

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
