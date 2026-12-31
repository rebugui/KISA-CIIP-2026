#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-04 | 웹 서비스 디렉터리 리스팅 방지 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-04"
ITEM_NAME="웹 서비스 디렉터리 리스팅 방지 설정"
GUIDELINE_PURPOSE="웹 서버에 대한 디렉터리 리스팅 기능을 차단하여 디렉터리 내의 모든 파일에 대한 접근 및 정보 노출을 차단하기 위함"
GUIDELINE_THREAT="디렉터리 리스팅 기능이 차단되지 않은 경우, 비인가자가 해당 디렉터리 내의 모든 파일의 리스트 확인 및 접근이 가능하고, 웹 서버의 구조 및 백업 파일이나 소스 파일 등 공개되면 안 되는 중요 파일들이 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="디렉터리 리스팅이 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="디렉터리 리스팅이 설정된 경우"
GUIDELINE_REMEDIATION="디렉터리 리스팅 기능 차단 설정"

if [[ $# == 0 && -n "${CIIP_JEUS_WEB_DESCRIPTOR:-}" ]]; then
    set -- "$CIIP_JEUS_WEB_DESCRIPTOR"
fi

result="MANUAL"
status="수동진단"
summary="실행 중인 애플리케이션의 jeus-web-dd.xml 경로를 지정하고 운영 배포본과 대조하세요."
evidence="- 배포 서술자: 확인 불가 (입력 없음 또는 읽기 실패)"
command_none "입력 파일 없음 또는 읽기 불가"
if [[ $# -gt 0 ]] && scan="$(jeus_index "$@" 2>/dev/null)"; then
    read -r result checked enabled incomplete <<< "$scan"
    printf -v evidence -- '- 확인한 배포 서술자: %s개\n- 리스팅 허용: %s개\n- 확인 불가: %s개' "$checked" "$enabled" "$incomplete"
    case "$result" in
        GOOD)
            status="양호"
            summary="제공된 배포 서술자에 디렉터리 리스팅 허용 설정이 없습니다."
            ;;
        VULNERABLE)
            status="취약"
            summary="제공된 배포 서술자에서 디렉터리 리스팅 허용 설정을 확인했습니다."
            ;;
        MANUAL)
            summary="일부 배포 서술자의 설정을 확인할 수 없습니다. 실행 중인 애플리케이션의 배포 설정을 함께 확인하세요."
            ;;
    esac
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence+=$'\n- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 비밀번호를 제외한 설정 근거를 대조하세요."
fi
if [[ -n "${checked:-}" && "${checked:-0}" != 0 ]]; then
    evidence+=$'\n- 확인 범위: 지정한 배포 서술자만 점검했습니다. 지정하지 않은 애플리케이션의 설정은 점검하지 않았습니다.'
fi
jeus_append_details "${scan:-}"
if ciip_reference_begin; then
    evidence+="$(jeus_domain_notes index allow-indexing "$@" 2>/dev/null || printf '\n- 참고 allow-indexing: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
