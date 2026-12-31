#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-64
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : 커널 및 패키지 버전 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

append_unix_patch_evidence() {
    local output
    command_result+=$'\n'"- $*: "
    if output=$(command_exec LC_ALL=C "$@" 2>/dev/null); then
        if [[ -n "$output" ]]; then
            command_result+="출력 $(printf '%s\n' "$output" | awk 'END {print NR}')줄"
            command_result+="$(awk '
                $1=="Patch:" && NF>=2 { printf "\n  - %s", $2 }
                $1 ~ /^pkg:/ { printf "\n  - %s %s", $1, $2 }
                $1 ~ /^[0-9][0-9][0-9][0-9]-/ && NF>=4 { printf "\n  - %s %s %s", $1, $2, $4 }
                NF==2 && $2 ~ /^(Succeeded|Failed|Canceled)$/ { printf "\n  - %s %s", $1, $2 }
            ' <<< "$output")"
        else
            command_result+="출력 없음"
        fi
    elif ! command -v "$1" >/dev/null 2>&1; then
        command_result+="명령 없음"
    else
        command_result+="조회 불가"
    fi
}



ITEM_ID="U-64"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="주기적인 패치 적용을 통해 시스템 안정성 및 보안성을 확보하기 위함"
GUIDELINE_THREAT="최신 보안 패치가 적용되지 않을 경우, 이미 알려진 취약점을 통하여 공격자에 의해 시스템 침해 사고 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="패치 적용 정책을 수립하여 주기적으로 패치 관리를 하고 있으며, 패치 관련 내용을 확인하고 적용하였을 경우"
GUIDELINE_CRITERIA_BAD="패치 적용 정책을 수립하지 않고 주기적으로 패치 관리를 하지 않거나, 패치 관련 내용을 확인하지 않고 적용하지 않고 있는 경우"
GUIDELINE_REMEDIATION="OS 관리자, 서비스 개발자가 패치 적용에 따른 서비스 영향 정도를 파악하여 OS 관리자 및 벤더에서 적용하도록 설정 ※ OS 패치의 경우 지속해서 취약점이 발표되고 있으므로 O/S 관리자, 서비스 개발자가 패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책을 수립하여 적용해야 함"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="정기 패치 정책과 적용 이력을 확인하고 설치 수준을 벤더 권고와 대조하세요."
    local release command_result
    release=$(command_exec uname -r 2>/dev/null || printf '조회 불가')
    command_result="- 커널: $release"
    if [[ "$release" == 5.10 ]]; then
        append_unix_patch_evidence showrev -p
    else
        append_unix_patch_evidence pkg list -v entire
        append_unix_patch_evidence pkg history -n 20
    fi

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        if [[ "$release" != 5.10 ]]; then
            unix_ref_pkg publisher publisher -H
            unix_ref_pkg latest list --no-refresh -afHv entire@latest
        fi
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
