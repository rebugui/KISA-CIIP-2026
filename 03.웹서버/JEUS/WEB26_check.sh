#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | JEUS | WEB-26 | 로그 디렉터리 및 파일 권한 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1
source "$SCRIPT_DIR/lib/web_log_permissions.sh" || exit 1

ITEM_ID="WEB-26"
ITEM_NAME="로그 디렉터리 및 파일 권한 설정"
GUIDELINE_PURPOSE="로그 파일에 공격자에게 유용한 정보가 들어 있을 수 있으므로 권한 관리를 통해 비인가자에 의한 정보 유출, 로그 파일의 훼손 및 변조를 방지하기 위함"
GUIDELINE_THREAT="로그 디렉터리 및 파일에 적절한 권한이 설정되어 있지 않은 경우, 비인가자가 로그 파일에 접근할 수 있으므로 사용자 및 시스템 정보 유출, 로그 파일 조작 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 없는 경우"
GUIDELINE_CRITERIA_BAD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 있는 경우"
GUIDELINE_REMEDIATION="로그 디렉터리 및 파일에 일반 사용자 접근 권한 제거 설정"

source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_log_config_incomplete=""
web_log_config_evidence=""
if [[ $# == 0 && -z "${CIIP_JEUS_LOG_DIR:-}" ]] && jeus_find_domain; then
    for log_dir in "$jeus_domain_dir"/servers/*/logs; do
        [[ -d "$log_dir" ]] || continue
        set -- "$@" "$log_dir"
        ciip_display_name shown "$log_dir"
        web_log_config_evidence+=$'\n'"  - $shown"
    done
    if (( $# )); then
        # Servers may write elsewhere, so the default folders alone never pass.
        web_log_config_incomplete=1
        web_log_config_evidence="- 자동으로 찾은 로그 폴더 (설정에서 바꾼 로그 경로는 확인 불가):$web_log_config_evidence"
    fi
elif [[ $# == 0 && -z "${CIIP_JEUS_LOG_DIR:-}" ]]; then
    web_log_config_evidence="${jeus_hidden_note#$'\n'}"
fi
diagnose_web_log_permissions CIIP_JEUS_LOG_DIR "" "$@"
