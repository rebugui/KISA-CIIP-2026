#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-20 | SSL/TLS 활성화

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob_tls.sh" || exit 1

ITEM_ID="WEB-20"
ITEM_NAME="SSL/TLS 활성화"
GUIDELINE_PURPOSE="서버와 클라이언트 간 통신 시 데이터의 평문 전송을 사용하지 않고 데이터가 암호화되는 SSL/TLS 인증 암호화 접속을 통해 스니핑을 통한 정보 유출의 위험을 방지하기 위함"
GUIDELINE_THREAT="웹상의 데이터 통신 시 서버와 클라이언트 간에 데이터를 평문 전송하는 경우, 간단한 도청(스니핑)을 통해 정보가 탈취 및 도용될 위험이 존재함 SSL/TLS가 활성화되어 있지 않을 경우, 데이터는 암호화되지 않아 공격자가 중간에서 데이터를 가로채거나 도청할 수 있으며, 더 나아가 평문으로 전송되어 중간에서 변경될 우려가 있어 데이터의 정확성이 훼손될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SSL/TLS 설정이 활성화되어 있는 경우"
GUIDELINE_CRITERIA_BAD="SSL/TLS 설정이 비활성화되어 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 내 SSL/TLS 활성화 설정"

# 적용 중인 전체 설정을 전달합니다. TLS 포트마다 --endpoint 뒤에 호스트명 또는 IP 주소와 포트를 지정합니다.
# 주소별 Listen 설정은 모두 지정한 루프백 주소와 일치해야 자동 검증합니다.
# 연결은 대상 호스트 또는 컨테이너의 루프백에서만 수행합니다.
# 기관 인증서가 필요하면 --ca-file 경로를 지정합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 TLS 리스너와 인증서 설정, 루프백 연결 증적을 확인하세요."
evidence="- TLS 설정: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(webtob_tls_inspect "$@" 2>/dev/null)"; then
    read -r result enabled disabled verified unknown <<< "$scan"
    printf -v evidence -- '- TLS 설정: %s개\n- TLS 미설정: %s개\n- 인증서 검증 연결: %s개\n- 확인 필요: %s개' \
        "$enabled" "$disabled" "$verified" "$unknown"
    if (( ! $# )); then evidence="- TLS 설정: 입력 없음, 확인 불가"; fi
    case "$result" in
        GOOD)
            status="양호"; summary="설정된 TLS 서비스의 인증서와 연결을 확인했습니다."
            if (( ! verified )); then summary="모든 서비스가 인증서를 지정한 TLS를 사용하거나 HTTPS로 전환하도록 설정돼 있습니다. 실제 연결은 확인하지 않았습니다."; fi ;;
        VULNERABLE) status="취약"; summary="제공된 운영 설정에 활성화된 TLS 리스너가 없습니다." ;;
    esac
fi
webtob_append_details "$scan"
if ciip_reference_begin; then
    evidence+="$(webtob_text_notes SSLFLAG "$@" 2>/dev/null || printf '\n- 참고 SSLFLAG: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
