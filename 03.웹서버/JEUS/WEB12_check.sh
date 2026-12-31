#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | JEUS | WEB-12 | 웹 서비스 링크 사용 금지

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-12"
ITEM_NAME="웹 서비스 링크 사용 금지"
GUIDELINE_PURPOSE="무분별한 심볼릭 링크, 별칭(aliases) 등을 제거하여 허용하지 않은 경로에서의 접근을 차단해 경로 검증을 우회한 시스템 파일 접근을 방지하기 위함"
GUIDELINE_THREAT="보안상 민감한 내용이 포함되어 있는 파일이 악의적인 사용자에게 노출될 경우 침해 사고로 이어질 위험이 존재함 접근을 허용한 웹 디렉터리 내에 서버의 다른 디렉터리나 파일들에 접근할 수 있는 심볼릭 링크, aliases, 바로가기 등이 존재하는 경우 해당 링크를 통해 허용하지 않은 다른 디렉터리에 액세스할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="심볼릭 링크,aliases, 바로가기 등의 링크 사용을 허용하지 않는 경우"
GUIDELINE_CRITERIA_BAD="심볼릭 링크,aliases, 바로가기 등의 링크 사용을 허용하는 경우"
GUIDELINE_REMEDIATION="웹 서비스 링크 사용 제한 설정"

# 운영 설정 파일과 서비스 루트를 함께 지정합니다. 루트마다 --document-root PATH를 사용합니다.
if [[ $# == 0 && -n "${CIIP_JEUS_WEB_DESCRIPTOR:-}" ]]; then
    set -- "$CIIP_JEUS_WEB_DESCRIPTOR"
fi
result="MANUAL"
status="수동진단"
summary="운영 설정 파일과 서비스 루트 경로를 지정하세요."
evidence="- 설정 및 서비스 루트: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if [[ $# -gt 0 ]] && scan="$(jeus_aliases JEUS "$@" 2>/dev/null)"; then
    read -r result checked enabled incomplete roots links roots_incomplete <<< "$scan"
    printf -v evidence -- '- 설정: %s개\n- 별칭 사용: %s개\n- 설정 확인 불가: %s개\n- 서비스 루트: %s개\n- 링크: %s개\n- 서비스 루트 확인 불가: %s개' \
        "$checked" "$enabled" "$incomplete" "$roots" "$links" "$roots_incomplete"
    case "$result" in
        MANUAL)
            summary="설정과 서비스 루트가 모두 포함되었는지 확인하고 발견된 링크의 실제 허용 여부를 점검하세요."
            ;;
        GOOD)
            status="양호"
            summary="제공된 운영 설정과 서비스 루트에서 별칭과 심볼릭 링크가 발견되지 않았습니다."
            ;;
        VULNERABLE)
            status="취약"
            summary="제공된 운영 설정에서 웹 경로 별칭을 확인했습니다."
            ;;
    esac
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence+=$'\n- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 비밀번호를 제외한 설정 근거를 대조하세요."
fi
if [[ "${checked:-0}" != 0 || "${roots:-0}" != 0 ]]; then
    evidence+=$'\n- 확인 범위: 지정한 설정 파일과 --document-root 경로만 점검했습니다. 지정하지 않은 애플리케이션과 경로는 점검하지 않았습니다.'
fi
jeus_append_details "${scan:-}"
if ciip_reference_begin; then
    evidence+="$(jeus_domain_notes alias '별칭' "$@" 2>/dev/null || printf '\n- 참고 별칭: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
