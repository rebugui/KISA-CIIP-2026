#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-15 | 웹 서비스의 불필요한 스크립트 매핑 제거

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-15"
ITEM_NAME="웹 서비스의 불필요한 스크립트 매핑 제거"
GUIDELINE_PURPOSE="웹 서비스에서 사용하지 않는 불필요 스크립트 매핑이 존재하는지 점검하여 잠재적 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 불필요한 스크립트 매핑을 제거하지 않은 경우, 버퍼오버플로우(Buffer Overflow), 서비스 거부 공격(Denial of Service), 크로스 사이트 스크립팅(Cross Site Scripting) 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 스크립트 매핑이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 스크립트 매핑이 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 스크립트 매핑 존재 여부 점검 및 제거 설정"

# 애플리케이션별로 적용되는 web.xml, webcommon.xml 및 web-fragment.xml을 인수로 전달합니다.
# CIIP_JEUS_APPROVED_SERVLET_MAPPINGS 파일에 서블릿명<TAB>URL 패턴을 한 행씩 기록합니다.
# 모든 앱의 유효 매핑과 앱별 승인 여부를 확인한 경우 CIIP_JEUS_MAPPING_SCOPE=complete를 지정합니다.
result="MANUAL"
status="수동진단"
summary="실행 중인 애플리케이션의 서술자와 승인 매핑 목록을 확인하세요."
evidence="- 서블릿 매핑: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(jeus_mappings "${CIIP_JEUS_APPROVED_SERVLET_MAPPINGS:-}" "$@" 2>/dev/null)"; then
    read -r result checked total excess incomplete <<< "$scan"
    printf -v evidence -- '- 서술자: %s개\n- 매핑: %s개\n- 미승인 매핑: %s개\n- 확인 불가: %s개' \
        "$checked" "$total" "$excess" "$incomplete"
    case "$result" in
        GOOD)
            if [[ "${CIIP_JEUS_MAPPING_SCOPE:-}" == complete ]]; then
                status="양호"
                summary="전체 배포 범위를 확인했고 서술자의 매핑이 승인 목록과 일치합니다."
            else
                result="MANUAL"
                summary="모든 앱의 유효 매핑과 앱별 승인 여부를 확인하세요."
            fi
            ;;
        VULNERABLE) status="취약"; summary="서술자에서 승인되지 않은 서블릿 매핑을 확인했습니다." ;;
    esac
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence+=$'\n- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 비밀번호를 제외한 설정 근거를 대조하세요."
fi
jeus_append_details "$scan"
if ciip_reference_begin; then
    evidence+="$(jeus_domain_notes mapping servlet-mapping "$@" 2>/dev/null || printf '\n- 참고 servlet-mapping: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
