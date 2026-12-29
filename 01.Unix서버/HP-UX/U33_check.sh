#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-33
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 하
# @Title       : 숨겨진 파일 및 디렉토리 검색 및 제거
# @Description : 숨겨진 파일(.) 및 의심스러운 파일 탐지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_unix_hidden_home_entries() {
    local passwd_file="$1" uid_min="$2" platform="${3:-}"
    local user uid home shell physical output seen duplicate
    local searched=0 files=0 directories=0 links=0 errors=0
    local seen_homes=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 로그인 계정 홈의 숨김 항목을 모두 확인할 수 없습니다."
    command_none "$passwd_file 파일 읽기 불가"

    if [[ -r "$passwd_file" ]]; then
        command_read "$passwd_file"
        while IFS=: read -r user _ uid _ _ home shell || [[ -n "$user" ]]; do
            case "$user" in ''|\#*|+*|-*) continue ;; esac
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]{1,10}$ ]]; then
                errors=$((errors + 1))
                continue
            fi
            case "$platform:$user:$((10#$uid))" in
                Solaris:nobody:60001|Solaris:noaccess:60002|Solaris:nobody4:65534) continue ;;
            esac
            if (( 10#$uid != 0 && 10#$uid < uid_min )); then
                continue
            fi
            if [[ "$home" != /* ]] ||
               ! physical=$(
                   local cd_rc=0
                   cd -P "$home" 2>/dev/null || cd_rc=$?
                   command_raw "cd -P $(command_quote "$home")" /dev/null "$cd_rc"
                   (( cd_rc == 0 )) && command_exec pwd -P && printf "."
               ); then
                errors=$((errors + 1))
                continue
            fi
            physical=${physical%$'\n.'}
            if [[ -z "${physical//\//}" ]]; then
                errors=$((errors + 1))
                continue
            fi
            duplicate=false
            for seen in ${seen_homes[@]+"${seen_homes[@]}"}; do
                if [[ "$seen" == "$physical" ]]; then
                    duplicate=true
                    break
                fi
            done
            [[ "$duplicate" == true ]] && continue
            seen_homes+=("$physical")
            searched=$((searched + 1))

            if ! output=$(set -o pipefail
                command_exec find "$physical/." -xdev -name '.*' ! -name . \( -type f -o -type d -o -type l \) \
                    -exec /bin/sh -c '
                        for entry do
                            if [ -L "$entry" ]; then printf "l\n"
                            elif [ -d "$entry" ]; then printf "d\n"
                            elif [ -f "$entry" ]; then printf "f\n"
                            else exit 1
                            fi
                        done
                    ' sh {} + 2>/dev/null |
                    awk '
                        $0 == "f" { files++ }
                        $0 == "d" { directories++ }
                        $0 == "l" { links++ }
                        END { printf "%d:%d:%d", files, directories, links }
                    '
            ); then
                errors=$((errors + 1))
            fi
            if [[ "$output" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
                files=$((files + 10#${BASH_REMATCH[1]}))
                directories=$((directories + 10#${BASH_REMATCH[2]}))
                links=$((links + 10#${BASH_REMATCH[3]}))
            else
                errors=$((errors + 1))
            fi
        done < "$passwd_file"
    else
        errors=$((errors + 1))
    fi

    printf -v command_result -- '- 검색한 로그인 계정 홈: %s개\n- 숨김 파일: %s개\n- 숨김 디렉터리: %s개\n- 숨김 링크: %s개\n- 확인 불가 또는 검색 오류: %s건\n- 확인 범위: 로컬 로그인 계정 홈과 동일한 파일 시스템' "$searched" "$files" "$directories" "$links" "$errors"
    if (( searched > 0 && files + directories + links == 0 && errors == 0 )); then
        inspection_summary="검색한 로그인 계정 홈에서 숨김 항목을 찾지 못했습니다."
    elif (( files + directories + links > 0 )); then
        inspection_summary="발견한 숨김 항목을 기관의 승인 목록 및 설치 내역과 대조하세요."
    fi
    inspection_summary+=" 홈 밖의 로컬 마운트에서도 숨김 항목을 검색하고 기관 승인 목록과 대조하세요."
}



ITEM_ID="U-33"
ITEM_NAME="숨겨진 파일 및 디렉토리 검색 및 제거"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="숨겨진 파일 및 디렉토리 중 의심스러운 내용은 정상 사용자가 아닌 공격자에 의해 생성되었을 가능성이 높으므로 이를 제거하여 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="숨겨진 파일 및 디렉토리를 방치할 경우, 비인가자가 생성한 악성 파일 또는 백 도어 등을 탐지하지 못할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요하거나 의심스러운 숨겨진 파일 및 디렉토리를 제거한 경우"
GUIDELINE_CRITERIA_BAD="불필요하거나 의심스러운 숨겨진 파일 및 디렉토리를 제거하지 않은 경우"
GUIDELINE_REMEDIATION="ls -al 명령어로 숨겨진 파일 존재 파악 후 불법적이거나 의심스러운 파일을 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result
    audit_unix_hidden_home_entries /etc/passwd 1000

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
