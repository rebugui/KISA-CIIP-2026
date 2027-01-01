#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 하
# KISA CIIP 2026 | JEUS | WEB-22 | 에러 페이지 관리

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/error_capture.sh" || exit 1
web_instance_scope || exit 1

ITEM_ID="WEB-22"
ITEM_NAME="에러 페이지 관리"
GUIDELINE_PURPOSE="에러 페이지에서 웹 서버 버전 및 종류, OS 정보 등 웹 서버와 관련된 불필요한 정보 및 에러 코드를 통한 기술적 취약점이 노출되는 것을 최소화하기 위함"
GUIDELINE_THREAT="에러 페이지에서 불필요한 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점 등을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함 필수 에러 코드에 대해 일원화된 에러 페이지로 관리하지 않는 경우 에러 코드를 통해 각종 정보 유추의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서비스 에러 페이지가 별도로 지정된 경우"
GUIDELINE_CRITERIA_BAD="웹 서비스 에러 페이지가 별도로 지정되지 않거나 에러 발생 시 중요 정보가 노출되는 경우"
GUIDELINE_REMEDIATION="필수 에러 코드에 대해 일원화된 에러 페이지 사용 및 에러 페이지 내 불필요 정보 노출 제한 설정"

# 리스너·가상 호스트·애플리케이션별로 실행합니다. 기본 점검 코드는 404와 500입니다.
# 실제 운영에서 필요한 코드 목록은 --required 403 404 500처럼 지정합니다.
# 승인된 오류 페이지 본문과 수집한 HTTP 응답(헤더 및 본문)을 비교합니다.
# 운영 설정 web.xml 또는 webcommon.xml를 확인하고 --case CODE APPROVED RESPONSE를 반복합니다.
# 제품 기본 페이지가 반환되는 것으로 확인된 코드는 --default CODE RESPONSE로 지정합니다.
result="MANUAL"
status="수동진단"
summary="필수 오류 코드별 실제 응답과 승인된 공용 오류 페이지를 확인하세요."
evidence="- 오류 응답: 확인 불가"
command_none "저장 응답 파일 없음 또는 읽기 불가"
scan=""
if scan="$(vendor_error_pages "$@" 2>/dev/null)"; then
    read -r result required checked bad incomplete inspected <<< "$scan"
    exposure="${bad}건"
    if [[ "$inspected" == 0 ]]; then exposure="확인 불가"
    elif [[ "$incomplete" != 0 ]]; then exposure+=" (확인한 응답 기준)"; fi
    printf -v evidence -- '- 필수 오류 코드: %s개\n- 승인 내용 일치: %s개\n- 기본 페이지 또는 정보 노출: %s\n- 추가 확인: %s건' \
        "$required" "$checked" "$exposure" "$incomplete"
    if [[ "$scan" == *$'\n'* ]]; then evidence+=$'\n'"${scan#*$'\n'}"; fi
    case "$result" in
        GOOD) status="양호"; summary="필수 오류 응답에서 승인된 페이지 내용을 확인했습니다." ;;
        VULNERABLE) status="취약"; summary="오류 응답에 제품 기본 페이지 또는 내부 정보 노출이 확인됐습니다." ;;
    esac
fi
if [[ -n "$scan" && ( " $* " == *" --case "* || " $* " == *" --default "* ) ]]; then
    evidence+=$'\n- 확인 범위: --case·--default로 지정한 응답만 점검했습니다. 다른 애플리케이션·가상 호스트와 지정하지 않은 오류 코드는 점검하지 않았습니다.'
fi
if ciip_reference_begin; then
    evidence+="$( (source "$SCRIPT_DIR/lib/jeus.sh" && jeus_domain_notes error error-page) 2>/dev/null || printf '\n- 참고 error-page: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
