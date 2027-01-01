#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 하
# KISA CIIP 2026 | JEUS | WEB-08 | 웹 서비스 파일 업로드 및 다운로드 용량 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-08"
ITEM_NAME="웹 서비스 파일 업로드 및 다운로드 용량 제한"
GUIDELINE_PURPOSE="기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함"
GUIDELINE_THREAT="웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="파일 업로드 및 다운로드 용량을 제한한 경우"
GUIDELINE_CRITERIA_BAD="파일 업로드 및 다운로드 용량을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정"

# 모든 업로드 경로의 운영 설정(JEUS web.xml 또는 WebtoB 설정)을 인수로 지정합니다.
# 다운로드 경로의 실제 제한을 확인한 뒤 LIMITED, DISABLED, UNLIMITED 중 하나를 지정합니다.
result="MANUAL"
status="수동진단"
summary="실제 업로드 설정과 다운로드 경로의 제한 여부를 확인하세요."
evidence="- 업로드 제한: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(web_evidence_details=1 web_servlet_transfer_limits jeus_facts JEUS UNKNOWN "$@" 2>/dev/null)"; then
    read -r _ limited unlimited unresolved <<< "$scan"
    printf -v evidence -- '- 업로드 제한: %s건\n- 미제한: %s건\n- 확인 필요: %s건' \
        "$limited" "$unlimited" "$unresolved"
    if (( ! $# )); then evidence="- 업로드 제한: 입력 없음, 확인 불가"; fi
    if (( unresolved )); then
        for descriptor in "$@"; do
            ciip_display_name shown_descriptor "$descriptor"
            evidence+=$'\n'"- 업로드 제한 확인 대상: $shown_descriptor"
        done
    fi
    if (( unlimited )); then
        summary="서술자에 제한 없는 업로드 설정이 있습니다. 실제 배포·프록시 제한과 다운로드 정책을 확인하세요."
    fi
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence+=$'\n- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 설정 근거를 대조하세요."
fi
jeus_append_details "$scan"
if [[ -n "${CIIP_JEUS_DOWNLOAD_LIMIT+x}" ]]; then
    ciip_display_name shown_limit "$CIIP_JEUS_DOWNLOAD_LIMIT"
    evidence+=$'\n'"- 다운로드 담당자 입력: ${shown_limit:-빈 값}"
    case "$CIIP_JEUS_DOWNLOAD_LIMIT" in
        LIMITED|DISABLED|UNLIMITED|UNKNOWN) ;;
        *) evidence+=" (확인 불가)" ;;
    esac
fi
if ciip_reference_begin; then
    evidence+="$(jeus_domain_notes limit max-file-size "$@" 2>/dev/null || printf '\n- 참고 max-file-size: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
