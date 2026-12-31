#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | WebtoB | WEB-26 | 로그 디렉터리 및 파일 권한 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1
source "$SCRIPT_DIR/lib/web_log_permissions.sh" || exit 1
source "$SCRIPT_DIR/lib/account_sources.sh" || exit 1

ITEM_ID="WEB-26"
ITEM_NAME="로그 디렉터리 및 파일 권한 설정"
GUIDELINE_PURPOSE="로그 파일에 공격자에게 유용한 정보가 들어 있을 수 있으므로 권한 관리를 통해 비인가자에 의한 정보 유출, 로그 파일의 훼손 및 변조를 방지하기 위함"
GUIDELINE_THREAT="로그 디렉터리 및 파일에 적절한 권한이 설정되어 있지 않은 경우, 비인가자가 로그 파일에 접근할 수 있으므로 사용자 및 시스템 정보 유출, 로그 파일 조작 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 없는 경우"
GUIDELINE_CRITERIA_BAD="로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 있는 경우"
GUIDELINE_REMEDIATION="로그 디렉터리 및 파일에 일반 사용자 접근 권한 제거 설정"

source "$SCRIPT_DIR/lib/webtob.sh" || exit 1

# 아직 없는 하위 폴더는 가장 가까운 기존 디렉터리로 범위를 확인한다.
log_scope_directory() {
    local dir="$1"
    while [[ "$dir" != / && "$dir" == */ ]]; do dir=${dir%/}; done
    while [[ ! -e "$dir" ]]; do
        [[ ! -L "$dir" && "${dir##*/}" != .. ]] || return 1
        dir=${dir%/*}
        [[ -n "$dir" ]] || return 1
    done
    [[ -d "$dir" && -x "$dir" ]] && webtob_physical_directory "$dir"
}

review_log_dirs() {
    local rows section key known path parent resolved mode shown
    # SERVER → SVRGROUP → NODE 연결이 확인된 경우에만 해당 설치 경로를 쓴다.
    if ! rows="$(webtob_collect CIIP_WEBTOB_KEYS=SYSLOGDIR,USRLOGDIR,WEBTOBDIR,NODENAME,SVGNAME \
        CIIP_WEBTOB_SECTION= awk -f "$SCRIPT_DIR/lib/webtob_text.awk" "$CIIP_WEBTOB_CONFIG" 2>/dev/null |
        awk -F '\t' '
            $1=="NODE" && $3=="@" { nodes[$2]=1 }
            $1=="NODE" && $3=="WEBTOBDIR" { base[$2]=$4 }
            $1=="SVRGROUP" && $3=="NODENAME" { host[$2]=$4 }
            $1=="SERVER" && $3=="SVGNAME" { group[$2]=$4 }
            ($1=="NODE" && $3=="SYSLOGDIR") ||
            ($1~/^(NODE|SVRGROUP|SERVER)$/ && $3=="USRLOGDIR") {
                section[++n]=$1; entry[n]=$2; key[n]=$3; path[n]=$4
            }
            END {
                for (i=1; i<=n; i++) {
                    name=entry[i]
                    if (section[i]=="SERVER") name=group[name]
                    if (section[i]!="NODE") name=host[name]
                    known=(name in nodes)
                    if (path[i]!="" && path[i]!~/^\//) {
                        if (known && base[name]~/^\//) {
                            dir=base[name]; sub(/\/$/, "", dir)
                            path[i]=dir "/" path[i]
                        } else known=0
                    }
                    print section[i] "\t" key[i] "\t" known "\t" path[i]
                }
            }')"; then
        web_log_config_incomplete=1
        web_log_config_evidence+="${web_log_config_evidence:+$'\n'}- http.m 로그 경로 확인 불가"
        return 0
    fi
    while IFS=$'\t' read -r section key known path; do
        case "$key" in
            SYSLOGDIR) key=SysLogDir ;;
            USRLOGDIR) key=UsrLogDir ;;
            *) continue ;;
        esac
        resolved=""
        if [[ "$known" == 1 && "$path" == /* ]] && resolved="$(log_scope_directory "$path")"; then
            for parent in "$@"; do
                [[ "$parent" == /* ]] && parent="$(webtob_physical_directory "$parent")" || continue
                if [[ "$resolved" == "$parent" || "$resolved" == "$parent/"* ]]; then continue 2; fi
            done
        fi
        if [[ "$path" == /* && -d "$path" ]] && mode="$(read_web_log_mode "${resolved:-$path}")"; then
            mode="권한 $mode"
        else
            mode="권한 확인 불가"
        fi
        [[ "$known" == 1 ]] || mode+=" · NODE 또는 설치 경로 확인 필요"
        ciip_display_name shown "$path"
        web_log_config_incomplete=1
        web_log_config_evidence+="${web_log_config_evidence:+$'\n'}- $section $key 사용 여부 확인: ${shown:-미지정} ($mode)"
    done <<< "$rows"
}

web_log_config_incomplete=""
web_log_config_evidence=""
if [[ $# == 0 && -z "${CIIP_WEBTOB_LOG_DIR:-}" ]] && webtob_installed_config; then
    webtob_find_logs
    set -- ${webtob_log_dirs[@]+"${webtob_log_dirs[@]}"}
fi
if (( $# == 0 )); then set -- "${CIIP_WEBTOB_LOG_DIR:-}"; fi
if [[ -n "${CIIP_WEBTOB_CONFIG:-}" && "$(webtob_format "$CIIP_WEBTOB_CONFIG" "$CIIP_WEBTOB_CONFIG" 2>/dev/null)" == text ]]; then
    review_log_dirs "$@"
fi
diagnose_web_log_permissions CIIP_WEBTOB_LOG_DIR "" "$@"
