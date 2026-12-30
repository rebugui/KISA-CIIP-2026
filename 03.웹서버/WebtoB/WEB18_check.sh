#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-18 | 웹 서비스 WebDAV 비활성화

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1

ITEM_ID="WEB-18"
ITEM_NAME="웹 서비스 WebDAV 비활성화"
GUIDELINE_PURPOSE="WebDAV 서비스를 비활성화하여,WebDAV에서 발견되는 다수의 인증 우회 취약점을 제거하고자함"
GUIDELINE_THREAT="WebDAV가 활성화되어 있는 경우 웹 서비스에 악의적으로 작성된 요청을 이용하여 인증을 우회함으로써 비밀번호로 보호된 WebDAV의 자원에 접근 (디렉터리 열람, 파일 다운로드 등)이 가능하며, WebDAV에 의해 호출된 일부 구성 요소에 매개 변수를 정확하게 점검하지 않는 결함이 존재하여, 이로 인해 버퍼 오버 런이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WebDAV 서비스를 비활성화하고 있는 경우"
GUIDELINE_CRITERIA_BAD="WebDAV 서비스를 활성화하고 있는 경우"
GUIDELINE_REMEDIATION="WebDAV 서비스 비활성화 설정"

# 운영 http.m 또는 JSON·YAML 설정 사본을 전달합니다. ACCESS 재정의가 있으면 모든 계층의 제한을 확인합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 노드와 가상 호스트의 WebDAV 허용 메서드 및 상위 서버 설정을 확인하세요."
evidence="- WebDAV 설정: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(webtob_methods "$@" 2>/dev/null)"; then
    read -r result disabled enabled unknown <<< "$scan"
    printf -v evidence -- '- WebDAV 미허용: %s개\n- WebDAV 메서드 허용: %s개\n- 확인 필요: %s개' "$disabled" "$enabled" "$unknown"
    if (( ! $# )); then evidence="- WebDAV: 입력 없음, 확인 불가"; fi
    case "$result" in
        GOOD) status="양호"; summary="제공된 WebtoB HTTP 설정에 WebDAV 메서드 허용이 없습니다." ;;
        VULNERABLE) status="취약"; summary="WebtoB 노드 또는 가상 호스트에 WebDAV 메서드 허용이 설정돼 있습니다." ;;
    esac
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" 적용된 설정 사본과 점검 범위를 대조하세요."
fi
webtob_append_details "$scan"
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
