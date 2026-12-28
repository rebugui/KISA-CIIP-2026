#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-25
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : 주기적 보안 패치 및 벤더 권고 사항 적용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start

web_command_package() {
    local executable="$1" record owner
    local package='[[:alnum:]][[:alnum:].+_~-]*(:[[:alnum:]-]+)?'
    local version='[[:digit:]][[:alnum:].+_~:-]*'
    ! command -v rpm >/dev/null 2>&1 || command_ran "rpm -qf -- $executable"
    if command -v rpm >/dev/null 2>&1 &&
        record="$(LC_ALL=C rpm -qf --qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' -- "$executable" 2>/dev/null)" &&
        [[ "$record" =~ ^$package[[:blank:]]$version$ ]]; then
        printf '%s\n' "$record"
        return 0
    fi
    ! command -v dpkg-query >/dev/null 2>&1 || command_ran "dpkg-query -S -- $executable"
    if command -v dpkg-query >/dev/null 2>&1 &&
        record="$(LC_ALL=C dpkg-query -S -- "$executable" 2>/dev/null)"; then
        owner="${record%%: *}"
        if [[ "$owner" =~ ^$package$ && "$record" == "$owner: $executable" ]] &&
            command_ran "dpkg-query -W -- $owner" &&
            record="$(LC_ALL=C dpkg-query -W -f='${binary:Package} ${Version} ${db:Status-Status}\n' -- "$owner" 2>/dev/null)" &&
            [[ "$record" =~ ^($package[[:blank:]]$version)[[:blank:]]installed$ ]]; then
            printf '%s\n' "${BASH_REMATCH[1]}"
            return 0
        fi
    fi
    return 1
}

ITEM_ID="WEB-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
SEVERITY="상"

GUIDELINE_PURPOSE="주기적인 최신 보안 패치를 통해 보안성 및 시스템 안정성을 확보하기 위함"
GUIDELINE_THREAT="주기적으로 최신 보안 패치를 적용하지 않을 경우, 알려진 취약점을 이용한 공격 또는 새로운 공격에 대한 침해 사고 발생 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="최신 보안 패치가 적용되어 있으며, 패치 적용 정책을 수립하여 주기적인 패치 관리를 하는 경우"
GUIDELINE_CRITERIA_BAD="최신 보안 패치가 적용되어 있지 않거나 패치 적용 정책을 수립 및 주기적인 패치 관리를 하지 않는 경우"
GUIDELINE_REMEDIATION="패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수립 및 적용하도록 설정"

diagnose() {
    local executable banner line installed_package evidence="" pid="${CIIP_NGINX_SERVICE_PID:-}"
    local pattern='^nginx version: nginx/([0-9]+\.[0-9]+\.[0-9]+)([[:blank:]]|$)'
    local summary="대상 Nginx 설치 경로와 버전 조회 명령의 실행 상태를 확인하세요."

    ! executable="$(type -P nginx)" || command_ran "$executable -v"
    if executable="$(type -P nginx)" && banner="$(LC_ALL=C "$executable" -v </dev/null 2>&1)"; then
        while IFS= read -r line; do
            if [[ "$line" =~ $pattern ]]; then
                evidence="${BASH_REMATCH[1]}"
                if installed_package="$(web_command_package "$executable")"; then
                    evidence+=$'\n'"조회 명령 패키지 $installed_package"
                fi
                summary="설치 버전과 실제 실행 빌드가 일치하는지 확인하고 벤더 및 배포판 보안 권고와 정기 패치 이력을 대조하세요."
                [[ ! "$pid" =~ ^[1-9][0-9]*$ ]] || command_ran "test /proc/$pid/exe -ef $executable"
                if [[ "$pid" =~ ^[1-9][0-9]*$ && "/proc/$pid/exe" -ef "$executable" ]]; then
                    summary="지정한 서비스 프로세스와 조회한 실행 파일이 일치합니다. 벤더 및 배포판 보안 권고와 정기 패치 이력을 대조하세요."
                fi
                break
            fi
        done <<< "$banner"
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" "$(command_report 'nginx 실행 파일을 찾지 못함')" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
