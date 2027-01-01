#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-64
# @Category    : Unix Server
# @Platform    : Debian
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


    local status="수동진단"
    local inspection_summary="패치 정책, 적용 주기 및 보안 권고별 적용 내역을 확인하세요."
    local command_result kernel catalog indices=0 file periodic upgrade
    local count=0 security=0 rows line display details=""
    diagnosis_result="MANUAL"

    if kernel=$(command_exec uname -r 2>/dev/null) && [[ "$kernel" =~ [^[:space:]] ]]; then
        command_result="- 실행 커널: $kernel"
    else
        command_result="- 실행 커널: 확인 불가 (uname -r 조회 실패 또는 빈 응답)"
    fi
    local release
    if release=$(command_exec awk '/^(PRETTY_NAME|VERSION_ID)=/ { print }' /etc/os-release 2>/dev/null) && [[ -n "$release" ]]; then
        while IFS= read -r line; do
            ciip_display_name display "$line"
            command_result+=$'\n'"- 배포판 ($display)"
        done <<< "$release"
    else
        command_result+=$'\n- 배포판: 확인 불가 (/etc/os-release)'
    fi
    for file in /var/lib/apt/lists/*_Packages*; do
        if [[ -s "$file" ]]; then
            indices=$((indices + 1))
        fi
    done
    command_result+=$'\n'"- 로컬 APT 패키지 인덱스: ${indices}개"

    if (( indices == 0 )); then
        command_result+=$'\n'"- 업데이트 후보: 확인 불가 (로컬 인덱스 없음)"
    elif catalog=$(command_exec LC_ALL=C apt list --upgradable 2>/dev/null); then
        rows=$(awk '$1 ~ /\// && /\[upgradable from:/ {
            print ($1 ~ /[-]security([,/]|$)/ ? 1 : 0) $0
        }' <<< "$catalog")
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            count=$((count+1))
            security=$((security+${line:0:1}))
            ciip_display_name display "${line:1}"
            details+=$'\n'"  - $display"
        done <<< "$rows"
        command_result+=$'\n'"- 업데이트 후보: ${count}개, 보안 저장소 후보 ${security}개 (로컬 인덱스 기준)$details"
    else
        command_result+=$'\n'"- 업데이트 후보: 확인 불가 (apt 조회 실패)"
    fi

    if periodic=$(command_exec apt-config shell update APT::Periodic::Update-Package-Lists \
        unattended APT::Periodic::Unattended-Upgrade 2>/dev/null); then
        if [[ -n "$periodic" ]]; then
            command_result+=$'\n'"- APT 주기 설정: 있음 (정책과 실행 이력은 별도 확인 필요)"
        else
            command_result+=$'\n'"- APT 주기 설정: 없음 (패키지 목록 갱신 및 무인 업데이트 주기 미지정)"
        fi
    else
        command_result+=$'\n'"- APT 주기 설정: 확인 불가 (apt-config 조회 실패)"
    fi

    if [[ -f /var/log/dpkg.log ]] && upgrade=$(command_exec awk '
        $3 == "upgrade" && NF >= 6 && $5 != $6 &&
        $1 ~ /^[0-9-]+$/ && $2 ~ /^[0-9:]+$/ { last=$1 " " $2 }
        END { print last }
    ' /var/log/dpkg.log 2>/dev/null); then
        command_result+=$'\n'"- dpkg 로그의 마지막 패키지 버전 변경: ${upgrade:-기록 없음}"
    else
        command_result+=$'\n'"- dpkg 로그: 확인 불가 (/var/log/dpkg.log가 없거나 조회 실패)"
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
