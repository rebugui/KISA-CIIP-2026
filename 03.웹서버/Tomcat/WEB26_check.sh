#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-26
# @Category    : Server
# @Platform    : Tomcat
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
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-26"
ITEM_NAME="로그 디렉터리 및 파일 권한 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="로그 파일에 공격자에게 유용한 정보가 들어 있을 수 있으므로 권한 관리를 통해 비인가자에 의한 정보 유출, 로그 파일의 훼손 및 변조를 방지하기 위함"
GUIDELINE_THREAT="로그 디렉터리 및 파일에 적절한 권한이 설정되어 있지 않은 경우, 비인가자가 로그 파일에 접근할 수 있으므로 사용자 및 시스템 정보 유출, 로그 파일 조작 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 없는 경우"
GUIDELINE_CRITERIA_BAD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 있는 경우"
GUIDELINE_REMEDIATION="로그 디렉터리 및 파일에 일반 사용자 접근 권한 제거 설정"

source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
web_log_config_incomplete=""
web_log_config_evidence=""
if (( $# == 0 )) && [[ -z "${CIIP_TOMCAT_LOG_DIR:-}" ]]; then
    tc_select_base
    if tc_read_server; then
        props=${tc_logging:-$tc_base/conf/logging.properties}
        tc_note "로그 설정: $props"
        logs=""
        if [[ "$props" != /* || ! -f "$props" || ! -r "$props" ]] ||
            ! logs=$(command_exec awk '
                { s=pending $0; pending=""; sub(/\r$/, "", s); sub(/^[[:space:]]+/, "", s) }
                s ~ /^[#!]/ { next }
                s ~ /\\$/ { pending=substr(s,1,length(s)-1); next }
                match(s,/[[:space:]]*[=:][[:space:]]*/) {
                    key=substr(s,1,RSTART-1); val=substr(s,RSTART+RLENGTH); sub(/[[:space:]]+$/, "", val)
                    if (key=="handlers" || key~/[.]handlers$/) {
                        n=split(val,list,/[[:space:],]+/)
                        for (i=1;i<=n;i++) if (list[i]!="") used[list[i]]=NR
                    } else if (sub(/[.]directory$/, "", key)) { dir[key]=val; line[key]=NR }
                }
                END {
                    for (h in used) {
                        if (h~/org[.]apache[.]juli[.](Async)?FileHandler$/)
                            print "LOG\t" (h in line?line[h]:used[h]) "\tv" (h in dir?dir[h]:"logs") "\t" h
                        else if (h!="java.util.logging.ConsoleHandler") print "UNKNOWN\t" used[h]
                    }
                    if (pending!="" || !NR) exit 1
                }' "$props"); then
            tc_unknown "$props"
        fi
        while IFS=$'\t' read -r kind line directory handler; do
            case "$kind" in
                ACCESS) source_file=$tc_server; handler=AccessLogValve ;;
                LOG) source_file=$props ;;
                UNKNOWN) tc_unknown "$props:$line Handler"; continue ;;
                *) continue ;;
            esac
            directory=${directory#v}
            directory=${directory:-logs}
            directory=${directory/'${catalina.base}'/$tc_base}
            if [[ "$directory" == *'$'* || "$directory" == *[[:cntrl:]]* ]]; then
                tc_unknown "$source_file:$line $handler"; continue
            fi
            [[ "$directory" == /* ]] || directory=$tc_base/$directory
            tc_note "$source_file:$line $handler directory=$directory"
            duplicate=0
            for path in "$@"; do if [[ "$path" == "$directory" ]]; then duplicate=1; fi; done
            if (( ! duplicate )); then set -- "$@" "$directory"; fi
        done <<< "$tc_inventory"$'\n'"$logs"
    fi
    if (( tc_partial || ! $# )); then web_log_config_incomplete=1; fi
    evidence=$tc_details
    tomcat_append_xml_errors
    web_log_config_evidence=$evidence
fi
diagnose_web_log_permissions CIIP_TOMCAT_LOG_DIR "" "$@"
