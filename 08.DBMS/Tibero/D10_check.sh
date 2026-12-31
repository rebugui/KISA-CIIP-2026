#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Tibero | D-10 | 원격에서 DB 서버로의 접속 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/tibero.sh" || exit 1


source "$SCRIPT_DIR/lib/listener_policy.sh" || exit 1

# Inspect a selected, approved copy of the active DB listener configuration.

diagnose_dbms_access_policy() {
    local result="MANUAL" status="수동진단" count evidence="- 설정 사본: 미지정" scan
    local summary="실행 중인 리스너의 설정 사본과 주소 체계(ipv4, ipv6, both)를 확인하고 기관 승인 주소 목록과 대조하세요."
    if (( $# > 0 )); then
        if [[ -L "$1" ]]; then evidence="- 입력 경로: 심볼릭 링크"
        elif [[ ! -f "$1" || ! -r "$1" ]]; then evidence="- 설정 사본: 읽기 불가"
        elif [[ "${CIIP_D10_ACTIVE_CONFIG:-0}" != 1 ]]; then
            evidence=$'- 설정 사본: 확인\n- 실행 인스턴스 적용 여부: 미확인'
        else
            evidence="- 설정 판독: 확인 불가"
        fi
    fi
    if [[ $# -ge 1 && $# -le 2 && "${CIIP_D10_ACTIVE_CONFIG:-0}" == 1 ]] &&
        scan="$(inspect_listener_policy "${CIIP_D10_ADDRESS_FAMILY:-}" "$@" 2>/dev/null)"; then
        read -r result count <<< "$scan"
        evidence="- 확인한 IP 규칙: ${count}개"
        if [[ "$scan" == *$'\n'* ]]; then evidence+=$'\n'"${scan#*$'\n'}"; fi
        case "$result" in
            GOOD)
                status="양호"
                summary="제공된 설정에서 지정 주소 범위에 대한 접속 제한을 확인했습니다."
                ;;
            VULNERABLE)
                status="취약"
                summary="제공된 설정에서 지정 주소로만 접속을 제한하는 규칙이 적용되지 않습니다."
                ;;
            MANUAL)
                evidence+=$'\n- 설정 판독: 확인 불가 (구문 또는 적용 범위 확인 필요)'
                summary="적용된 리스너의 주소 체계, 프로파일과 외부 허용 목록을 확인한 뒤 기관 승인 주소와 대조하세요."
                ;;
        esac
    fi
    # Shown for review only. A file found on disk does not prove what the running instance uses.
    local access_keys='LSNR_(INVITED|DENIED)_IP(_FILE)?'
    if (( $# == 0 )) && [[ "${TB_HOME:-}" == /* ]]; then
        evidence="- 실행 인스턴스 적용 여부: 미확인"
        if [[ "${TB_SID:-}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then
            listener_rules_display "${TB_HOME%/}/config/$TB_SID.tip" "$access_keys"
        else
            evidence+=$'\n- 설정 파일: TB_SID가 없거나 형식이 달라 찾지 못함'
        fi
    elif (( $# > 0 )) && [[ "$result" != GOOD && ! -L "$1" && -f "$1" && -r "$1" && "$evidence" != *"- LSNR_INVITED_IP"* ]]; then
        listener_rules_display "$1" "$access_keys"
    fi
    if (( $# > 0 )); then listener_config_raw "$1"
    elif [[ "${TB_HOME:-}" == /* && "${TB_SID:-}" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then listener_config_raw "${TB_HOME%/}/config/$TB_SID.tip"; fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-10"
ITEM_NAME="원격에서 DB 서버로의 접속 제한"
GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

dbms_check() {
    diagnose_dbms_access_policy "$@"
}
tibero_run "$@"
