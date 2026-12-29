#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-10
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 불필요한 프 록 시 설정 제한
# @Description : 불필요한 프록시 설정 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-10"
ITEM_NAME="불필요한 프 록 시 설정 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함"
GUIDELINE_THREAT="불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 Proxy 설정을 제한한 경우"
GUIDELINE_CRITERIA_BAD="불필요한 Proxy 설정을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="불필요한 Proxy 설정 존재 여부 점검 및 제한 설정"

diagnose() {
    local count
    local result="MANUAL" status="수동진단" evidence="- 프록시 지시자: 확인 불가 (Apache 설정 조회 실패)"
    local summary="실제 Apache 주 설정과 포함 파일을 확인하세요."
    local proxy_pattern='^[[:blank:]]*(proxypass(match|reverse)?|proxyremote(match)?|balancermember)[[:blank:]]|^[[:blank:]]*proxyrequests[[:blank:]]+"?on([[:blank:]"]|$)|^[[:blank:]]*proxyexpressenable[[:blank:]]+"?on([[:blank:]"]|$)|^[[:blank:]]*sethandler[[:blank:]]+"?proxy:|^[[:blank:]]*rewriterule[[:blank:]].*[[][[:blank:]]*([^]]*,[[:blank:]]*)?(p|proxy)[[:blank:]]*(,|[]])'
    if count="$(scan_apache_directives "$proxy_pattern")"; then
        evidence="- 프록시 지시자: ${count}건"
        if (( count )); then
            summary="프록시 설정의 적용 범위와 업무 필요성을 검토하세요."
        else
            result="GOOD"
            status="양호"
            summary="Apache 주 설정과 포함 파일에서 프록시 지시자를 찾지 못했습니다."
        fi
    elif ! apache_inspection_executable >/dev/null; then
        evidence="- Apache 설정 조회 도구: 명령 없음"
    fi
    if [[ "$result" == GOOD ]] && apache_other_instance; then
        evidence+=$'\n- 확인 범위: 다른 Apache 인스턴스 확인 필요'
        result="MANUAL" status="수동진단"
        summary="실행 중이거나 구성된 다른 Apache 인스턴스를 확인하지 않았습니다. 대상 설정을 CIIP_APACHE_CONFIG로 지정해 점검하세요."
    fi
    if [[ "$result" == GOOD ]] && apache_access_scope_unknown; then
        evidence+=$'\n- 확인 범위: 접근 파일 이름 및 경로 매핑 확인 필요'
        result="MANUAL" status="수동진단"
        summary="기본 .htaccess 외 AccessFileName 또는 Alias 계열 매핑 선언의 접근 파일을 모두 수집하지 못했습니다. 매핑 대상은 문서 루트 내부일 수도 있으며, 프록시 존재·AllowOverride 적용·업무 필요성은 별도 확인하세요."
    fi
    if [[ "$result" == GOOD ]] && apache_htaccess_proxy "$proxy_pattern"; then
        evidence+=$'\n- 확인 범위: 문서 루트 하위 .htaccess 규칙 또는 읽기 권한 확인 필요'
        result="MANUAL" status="수동진단"
        summary="문서 루트와 하위 경로의 .htaccess 프록시 규칙, 읽지 못한 경로 및 AllowOverride 적용 여부를 확인하세요."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
