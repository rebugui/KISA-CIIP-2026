#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-13 | 웹 서비스 설정 파일 노출 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-13"
ITEM_NAME="웹 서비스 설정 파일 노출 제한"
GUIDELINE_PURPOSE="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하여, DB 연결 정보(사용자 이름, 비밀번호 등)가 외부에 노출되거나 공격자의 DB 접근 및 관리자 권한 획득 등의 다양한 공격을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하지 않을 경우, DB 연결 파일에 존재하는 데이터베이스 관련 정보(IP 주소, DB 명, 비밀번호), 서버 내부 IP 주소, 웹 서비스 환경 설정 정보 등 보안상 민감한 내용이 악의적인 사용자에게 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하고, 불필요한 스크립트 매핑이 제거된 경우"
GUIDELINE_CRITERIA_BAD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하지 않거나, 불필요한 스크립트 매핑이 제거되지 않은 경우"
GUIDELINE_REMEDIATION="DB 연결 파일에 대한 접근 권한 제한 또는 불필요한 스크립트 매핑 제거 등을 통한 웹 서비스 내 DB 연결 취약점 제거 설정"

# domain.xml 뒤에 적용 중인 모든 jeus-web-dd.xml을 전달합니다.
# CIIP_JEUS_APPROVED_DATA_SOURCES에 승인된 JNDI 이름(없으면 데이터 소스 ID) 목록을 지정합니다.
# 불필요한 스크립트 매핑 및 웹 경로 노출을 별도로 확인한 결과를
# CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW에 RESTRICTED 또는 EXPOSED로 지정합니다.
result="MANUAL"
status="수동진단"
summary="운영 설정과 승인 데이터 소스 및 웹 경로 접근 제한을 확인하세요."
evidence="- 데이터 소스 설정: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if [[ $# == 0 ]] && jeus_find_domain && [[ -f "$jeus_domain_dir/config/domain.xml" ]]; then
    set -- "$jeus_domain_dir/config/domain.xml"
fi
if [[ $# -gt 0 ]] && scan="$(jeus_datasources "${CIIP_JEUS_APPROVED_DATA_SOURCES:-}" "$@" 2>/dev/null)"; then
    read -r result checked exposed excess incomplete <<< "$scan"
    printf -v evidence -- '- 서술자: %s개\n- 설정 권한 초과: %s개\n- 미승인 연결: %s개\n- 확인 필요: %s개' \
        "$checked" "$exposed" "$excess" "$incomplete"
    case "${CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW:-}" in
        RESTRICTED|EXPOSED) evidence+=$'\n'"- 웹 접근에 대한 담당자 입력: ${CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW}" ;;
    esac
    if [[ "$result" == VULNERABLE ]]; then
        status="취약"
        summary="제공된 설정 파일에서 권한 초과 또는 미승인 데이터 소스 연결을 확인했습니다."
    else
        result="MANUAL"
        summary="웹 요청에서 데이터 소스에 접근할 수 있는지 운영 매핑 및 접근 통제 증적을 확인하세요."
    fi
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence+=$'\n- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 설정 근거를 대조하세요."
fi
jeus_append_details "${scan:-}"
if (( ! $# )); then evidence+="$jeus_hidden_note"; fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_jeus_config "${1:-}"
    for descriptor in "$@"; do web_notes wn_text JEUS all "$descriptor" "데이터 소스 설정 파일"; done
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
