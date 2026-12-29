#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-26
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 중
# @Title       : 로그 디렉터리 및 파일 권한 설정
# @Description : 로그 디렉터리 및 파일에 대한 적절한 권한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start

source "$SCRIPT_DIR/lib/web_log_permissions.sh" || exit 1
source "$SCRIPT_DIR/lib/nginx.sh" || exit 1

ITEM_ID="WEB-26"
ITEM_NAME="로그 디렉터리 및 파일 권한 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="로그 파일에 공격자에게 유용한 정보가 들어 있을 수 있으므로 권한 관리를 통해 비인가자에 의한 정보 유출, 로그 파일의 훼손 및 변조를 방지하기 위함"
GUIDELINE_THREAT="로그 디렉터리 및 파일에 적절한 권한이 설정되어 있지 않은 경우, 비인가자가 로그 파일에 접근할 수 있으므로 사용자 및 시스템 정보 유출, 로그 파일 조작 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 없는 경우"
GUIDELINE_CRITERIA_BAD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 있는 경우"
GUIDELINE_REMEDIATION="로그 디렉터리 및 파일에 일반 사용자 접근 권한 제거 설정"

web_log_config_incomplete=""
nginx_collect logs || :
web_log_config_evidence="$ng_details"
if [[ "$ng_result" != GOOD ]] && nginx_config_unknown; then web_log_config_incomplete=1; fi
if (( ! $# )) && [[ -n "${CIIP_NGINX_LOG_DIR:-}" ]]; then set -- "$CIIP_NGINX_LOG_DIR"; fi
if (( ng_complete )); then
    if [[ "$ng_records" != *access_log$'\t'* ]]; then ng_records+=$'\naccess_log\t'"$ng_access"; fi
    if [[ "$ng_records" != *error_log$'\t'* ]]; then ng_records+=$'\nerror_log\t'"$ng_error"; fi
    while IFS=$'\t' read -r kind path; do
        [[ -n "$kind" ]] || continue
        case "$path" in
            off) continue ;;
            ""|stderr|syslog:*|memory:*|/dev/*|*'$'*)
                web_log_config_incomplete=1
                web_log_config_evidence+=$'\n'"- $kind: 로컬 경로 확인 불가 (${path:-기본 경로 미확인})"
                continue ;;
        esac
        if [[ "$path" != /* && "$ng_prefix" == /* ]]; then path="${ng_prefix%/}/$path"; fi
        if [[ "$path" != /* || ! -f "$path" || -L "$path" ]]; then
            web_log_config_incomplete=1
            web_log_config_evidence+=$'\n'"- $path: 로컬 일반 파일 확인 불가"
            continue
        fi
        directory=${path%/*}
        if [[ -z "$directory" ]]; then web_log_config_incomplete=1; continue; fi
        for entry in "$path" "$directory"; do
            mode="$(read_web_log_mode "$entry" 2>/dev/null)" || mode="확인 불가"
            web_log_config_evidence+=$'\n'"- $entry: 권한 $mode"
        done
        known=0
        for existing in "$@"; do
            if [[ "$existing" -ef "$directory" ]]; then known=1; break; fi
        done
        if (( !known )); then set -- "$@" "$directory"; fi
    done <<< "$ng_records"
fi
diagnose_web_log_permissions CIIP_NGINX_LOG_DIR nginx.pid "$@"
