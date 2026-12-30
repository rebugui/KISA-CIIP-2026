#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-64
# @Category    : UNIX > 3. 서비스 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (상)
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : OS 보안 패치 적용 상태 및 패치 관리 정책 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-64"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
SEVERITY="(상)"

GUIDELINE_PURPOSE="주기적인 패치 적용을 통해 시스템 안정성 및 보안성을 확보하기 위함"
GUIDELINE_THREAT="최신 보안 패치가 적용되지 않을 경우, 이미 알려진 취약점을 통하여 공격자에 의해 시스템 침해 사고 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="패치 적용 정책을 수립하여 주기적으로 패치 관리를 하고 있으며, 패치 관련 내용을 확인하고 적용하였을 경우"
GUIDELINE_CRITERIA_BAD="패치 적용 정책을 수립하지 않고 주기적으로 패치 관리를 하지 않거나, 패치 관련 내용을 확인하지 않고 적용하지 않고 있는 경우"
GUIDELINE_REMEDIATION="OS 관리자, 서비스 개발자가 패치 적용에 따른 서비스 영향 정도를 파악하여 OS 관리자 및 벤더에서 적용하도록 설정 ※ OS 패치의 경우 지속해서 취약점이 발표되고 있으므로 O/S 관리자, 서비스 개발자가 패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책을 수립하여 적용해야 함"

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="패치 정책, 적용 주기 및 보안 권고별 적용 내역을 확인하세요."
    local command_result kernel security history latest line display details="" count=0
    local -a dnf_query=(dnf --cacheonly --noplugins --quiet)

    kernel=$(command_exec uname -r 2>/dev/null || true)
    command_result="- 실행 커널: ${kernel:-확인 불가 (커널 버전 미확인)}"
    local release
    if release=$(command_exec awk '/^(PRETTY_NAME|VERSION_ID)=/ { print }' /etc/os-release 2>/dev/null) && [[ -n "$release" ]]; then
        while IFS= read -r line; do
            ciip_display_name display "$line"
            command_result+=$'\n'"- 배포판 ($display)"
        done <<< "$release"
    else
        command_result+=$'\n- 배포판: 확인 불가 (/etc/os-release)'
    fi
    if security=$(command_exec LC_ALL=C "${dnf_query[@]}" --setopt='*.skip_if_unavailable=False' \
        updateinfo list --updates --security 2>/dev/null); then
        security=$(awk '$1 ~ /^[[:alnum:]_-]+:[0-9]+$/ {
            if (!($1 in packages)) ids[++n]=$1
            packages[$1]=packages[$1] (packages[$1] ? ", " : "") $NF
        }
        END { for (i=1; i<=n; i++) print ids[i], packages[ids[i]] }' <<< "$security")
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            ciip_display_name display "$line"
            details+=$'\n'"  - $display"
            count=$((count+1))
        done <<< "$security"
        command_result+=$'\n'"- DNF 로컬 캐시의 적용 후보 보안 권고: ${count}건$details"
    else
        command_result+=$'\n'"- 보안 권고 후보: 확인 불가 (DNF 로컬 캐시 또는 명령 확인 필요)"
    fi

    if history=$(command_exec LC_ALL=C "${dnf_query[@]}" history list 2>/dev/null); then
        latest=$(awk -F'|' '
            $1 ~ /^[[:space:]]*[0-9]+[[:space:]]*$/ &&
            $4 ~ /(^|[[:space:],])(Upgrade|U)([[:space:],]|$)/ {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", $3)
                if ($3 ~ /^[0-9-]+ [0-9:]+$/) { print $3; exit }
            }
        ' <<< "$history")
        command_result+=$'\n'"- DNF 최근 목록의 마지막 업그레이드: ${latest:-일치하는 기록 없음}"
    else
        command_result+=$'\n'"- DNF 트랜잭션 이력: 확인 불가 (조회 실패)"
    fi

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
        redhat_limited_check collect 'DNF 보안 권고 캐시와 트랜잭션 이력·기관 패치 정책을 함께 확인하세요.' \
            /var/cache/dnf /var/lib/dnf/history.sqlite /etc/dnf/dnf.conf
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
