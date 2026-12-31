#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 하
# KISA CIIP 2026 | Tomcat | WEB-08 | 웹 서비스 파일 업로드 및 다운로드 용량 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-08"
ITEM_NAME="웹 서비스 파일 업로드 및 다운로드 용량 제한"
GUIDELINE_PURPOSE="기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함"
GUIDELINE_THREAT="웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="파일 업로드 및 다운로드 용량을 제한한 경우"
GUIDELINE_CRITERIA_BAD="파일 업로드 및 다운로드 용량을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정"

# 모든 업로드 경로에 적용되는 애플리케이션 web.xml을 인수로 지정합니다.
# 다운로드 경로의 실제 제한을 확인한 뒤 LIMITED, DISABLED, UNLIMITED 중 하나를 지정합니다.
download="${CIIP_TOMCAT_DOWNLOAD_LIMIT:-UNKNOWN}"
case "$download" in
    LIMITED|DISABLED|UNLIMITED) ;;
    *) download="UNKNOWN" ;;
esac
result="MANUAL"
status="수동진단"
summary="실제 업로드 설정과 다운로드 경로의 제한 여부를 확인하세요."
case "$download" in
    LIMITED) download_label="제한" ;;
    DISABLED) download_label="다운로드 차단" ;;
    UNLIMITED) download_label="미제한" ;;
    *) download_label="확인 불가" ;;
esac
evidence="- 업로드 제한: 확인 불가
- 다운로드 제한 (담당자 입력): $download_label"
if scan="$(web_evidence_details=1 inspect_web_transfer_limits Tomcat UNKNOWN "$@" 2>/dev/null)"; then
    read -r _ limited unlimited unresolved <<< "$scan"
    evidence="- 업로드 제한: ${limited}건
- 업로드 미제한: ${unlimited}건
- 추가 확인: ${unresolved}건
- 다운로드 제한 (담당자 입력): $download_label"
    if [[ "$scan" == *$'\n'* ]]; then
        evidence+=$'\n- multipart-config 크기 단위: 바이트'
        tomcat_append_details "$scan"
    else
        evidence="- 업로드 제한: 확인 불가 (서술자 미지정 또는 유효한 multipart 설정 미확인)
- 다운로드 제한 (담당자 입력): $download_label"
    fi
    if (( unlimited )); then
        summary="제공된 서술자에 업로드 제한이 없는 multipart 설정이 있습니다. 실제 배포·프록시 제한 및 다운로드 정책과 대조하세요."
    fi
fi
if ciip_reference_begin; then
    if (( $# == 0 )); then
        evidence+="$(tc_config_notes defaults 2>/dev/null || printf '\n- 참고 기본 설정: 확인 불가')"
    else
        evidence+="$(tc_config_notes connector 2>/dev/null || printf '\n- 참고 maxPostSize: 확인 불가')"
    fi
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
