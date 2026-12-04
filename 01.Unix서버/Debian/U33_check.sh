#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-33
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : 숨겨진 파일 및 디렉토리 검색 및 제거
# @Description : 숨겨진 파일(.) 및 의심스러운 파일 탐지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"

audit_linux_hidden_home_entries() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 로그인 계정 홈의 숨김 항목을 모두 확인할 수 없습니다."
    command_result=""
    command_executed="로컬 로그인 계정 홈에서 find -xdev로 숨김 파일과 디렉터리 수집"
    local uid_min uid home shell output searched=0 files=0 directories=0 links=0 errors=0
    local -A seen_homes=()
    uid_min="$(awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { value=$2 } END { print value }' /etc/login.defs 2>/dev/null || true)"
    uid_min="${uid_min:-1000}"

    if [[ -r /etc/passwd ]]; then
        while IFS=: read -r _ _ uid _ _ home shell; do
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]+$ ]]; then
                errors=$((errors + 1))
                continue
            fi
            if (( 10#$uid != 0 && 10#$uid < 10#$uid_min )); then
                continue
            fi
            if [[ "$home" != /* || "$home" == / || ! -d "$home" ]]; then
                errors=$((errors + 1))
                continue
            fi
            [[ -z "${seen_homes[$home]+set}" ]] || continue
            seen_homes["$home"]=1
            searched=$((searched + 1))
            if ! output="$(set -o pipefail
                find -H "$home" -xdev -mindepth 1 -name '.*' \( -type f -o -type d -o -type l \) -printf '%y\n' 2>/dev/null |
                    awk '
                        $0 == "f" { files++ }
                        $0 == "d" { directories++ }
                        $0 == "l" { links++ }
                        END { printf "%d:%d:%d", files, directories, links }
                    '
            )"; then
                errors=$((errors + 1))
            fi
            if [[ "$output" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
                files=$((files + 10#${BASH_REMATCH[1]}))
                directories=$((directories + 10#${BASH_REMATCH[2]}))
                links=$((links + 10#${BASH_REMATCH[3]}))
            else
                errors=$((errors + 1))
            fi
        done </etc/passwd
        command_result="검색한 로그인 계정 홈 ${searched}개, 숨김 파일 ${files}개, 디렉터리 ${directories}개, 링크 ${links}개, 확인 불가 또는 검색 오류 ${errors}건"
        if (( searched > 0 && files + directories + links == 0 && errors == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="검색한 로컬 홈에서 숨김 파일·디렉터리·링크를 찾지 못했습니다."
        elif (( files + directories + links > 0 )); then
            inspection_summary="발견한 숨김 항목을 기관의 승인 목록 및 설치 내역과 대조하세요."
        fi
    fi
}



ITEM_ID="U-33"
ITEM_NAME="숨겨진 파일 및 디렉토리 검색 및 제거"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="숨겨진 파일 및 디렉토리 중 의심스러운 내용은 정상 사용자가 아닌 공격자에 의해 생성되었을 가능성이 높으므로 이를 제거하여 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="숨겨진 파일 및 디렉토리를 방치할 경우, 비인가자가 생성한 악성 파일 또는 백 도어 등을 탐지하지 못할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요하거나 의심스러운 숨겨진 파일 및 디렉토리를 제거한 경우"
GUIDELINE_CRITERIA_BAD="불필요하거나 의심스러운 숨겨진 파일 및 디렉토리를 제거하지 않은 경우"
GUIDELINE_REMEDIATION="ls-al 명령어로 숨겨진 파일 존재 파악 후 불법적이거나 의심스러운 파일을 제거하도록 설정".*\^" -ls로 확인 후 rm -rf로 제거"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status inspection_summary command_result command_executed
    audit_linux_hidden_home_entries

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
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
