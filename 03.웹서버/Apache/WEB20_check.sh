#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-20
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : SSL/TLS 활성화
# @Description : 웹 서비스 SSL/TLS 활성화 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-20"
ITEM_NAME="SSL/TLS 활성화"
SEVERITY="상"

GUIDELINE_PURPOSE="서버와 클라이언트 간 통신 시 데이터의 평문 전송을 사용하지 않고 데이터가 암호화되는 SSL/TLS 인증 암호화 접속을 통해 스니핑을 통한 정보 유출의 위험을 방지하기 위함"
GUIDELINE_THREAT="웹상의 데이터 통신 시 서버와 클라이언트 간에 데이터를 평문 전송하는 경우, 간단한 도청(스니핑)을 통해 정보가 탈취 및 도용될 위험이 존재함 SSL/TLS가 활성화되어 있지 않을 경우, 데이터는 암호화되지 않아 공격자가 중간에서 데이터를 가로채거나 도청할 수 있으며, 더 나아가 평문으로 전송되어 중간에서 변경될 우려가 있어 데이터의 정확성이 훼손될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SSL/TLS 설정이 활성화되어 있는 경우"
GUIDELINE_CRITERIA_BAD="SSL/TLS 설정이 비활성화되어 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 내 SSL/TLS 활성화 설정"

# Select the local HTTPS endpoint with CIIP_HTTPS_HOST, CIIP_HTTPS_PORT and
# CIIP_HTTP_LOOPBACK. Repeat for each listener and virtual host in scope.
host="${CIIP_HTTPS_HOST:-${CIIP_HTTP_HOST:-}}"
port="${CIIP_HTTPS_PORT:-443}"
loopback="${CIIP_HTTP_LOOPBACK:-127.0.0.1}"
CIIP_REPORT_INSTANCE="apache-tls:unselected"
if [[ -n "$host" ]]; then
    # A virtual host can serve different protocols on different local listeners.
    if [[ ( "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ || "$host" =~ ^\[[0-9A-Fa-f:]+\]$ ||
            ( "$host" == *:* && "$host" =~ ^[0-9A-Fa-f:]+$ ) ) &&
          "$port" =~ ^[1-9][0-9]{0,4}$ && ( "$loopback" == ::1 || "$loopback" =~ ^127\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ) ]]; then
        report_host=$(printf '%s' "$host" | LC_ALL=C tr 'A-Z' 'a-z')
        if [[ "$report_host" == *:* && "$report_host" != \[* ]]; then report_host="[$report_host]"; fi
        CIIP_REPORT_INSTANCE="https://${report_host}:${port} via ${loopback}"
    else
        CIIP_REPORT_INSTANCE="apache-tls:invalid"
        CIIP_HISTORY_UNSCOPED=1
    fi
fi
apache_collect tls
result="MANUAL"
summary="로컬 HTTPS 가상 호스트와 리스너를 지정하고 TLS 적용 여부를 확인하세요."
evidence=""
if [[ -n "$host" ]] &&
    scan="$(web_tls "$host" "$port" "$loopback" 2>/dev/null)"; then
    read -r result evidence <<< "$scan"
    case "$result" in
        GOOD) summary="선택한 로컬 가상 호스트에서 TLS 핸드셰이크에 성공했습니다." ;;
        VULNERABLE) summary="선택한 TLS 리스너가 평문 HTTP로 응답했습니다." ;;
        MANUAL) if [[ "$evidence" == HTTP* ]]; then
                    summary="평문 요청이 거부되었습니다. 해당 리스너의 TLS 설정과 클라이언트 인증서 요구 여부를 확인하세요."
                else
                    summary="로컬 리스너에서 TLS를 확인하지 못했습니다. curl 사용 가능 여부와 대상 가상 호스트의 TLS 연결 증적을 확인하세요."
                fi ;;
    esac
fi
case "$evidence" in
    HTTP*) evidence="- 평문 응답: $evidence" ;;
    TLS) evidence="- TLS 핸드셰이크: 성공" ;;
    *)
        if [[ -z "$host" ]]; then evidence="- HTTPS 가상 호스트: 미지정"
        elif [[ "$CIIP_REPORT_INSTANCE" == apache-tls:invalid ]]; then evidence="- HTTPS 접속 대상: 입력 형식 오류"
        elif ! command -v curl >/dev/null; then evidence="- curl: 명령 없음"
        else evidence="- TLS 연결: 확인 불가 (유효한 응답 미확인)"; fi ;;
esac
if [[ -z "$host" ]]; then
    evidence="$ap_details"$'\n'"$evidence"
    result="$ap_result"
    case "$result" in
        GOOD) summary="모든 서비스 호스트가 TLS를 쓰거나 모든 요청을 HTTPS로 전환합니다." ;;
        VULNERABLE) summary="Apache 설정에 TLS를 켠 서비스 호스트가 없습니다." ;;
        *) summary="호스트별 TLS 적용과 앞단 장비의 TLS 처리 여부를 확인하세요."
           (( ap_complete )) || summary="Apache 설정의 일부 또는 전체를 자동 수집하지 못했습니다. $summary" ;;
    esac
else
    evidence="$ap_details"$'\n'"$evidence"
    if [[ "$result" == GOOD && "$ap_result" == VULNERABLE ]]; then
        result=MANUAL
        summary="선택한 호스트의 TLS 연결은 성공했지만 Apache 설정에는 TLS를 켠 호스트가 없습니다. TLS를 처리하는 장비나 다른 서버를 확인하세요."
    fi
fi
apache_save
