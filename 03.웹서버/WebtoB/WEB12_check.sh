#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | WebtoB | WEB-12 | 웹 서비스 링크 사용 금지

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1

inspect_evidence() (
    local details=""
    shift
    local file value checked=0 enabled=0 partial=0 roots=0 links=0 unavailable=0 linked="" verdict=MANUAL tmp
    tmp=$(mktemp -d) || exit 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    local matched scanned_root physical
    local -a configs=() scanned_roots=()
    while (( $# )); do
        if [[ "$1" == --document-root ]]; then
            (( $# >= 2 )) || return 1
            file="$2"; shift 2
            # A trailing slash or dot would hide that the root itself is a link.
            while [[ "$file" == ?*/ || "$file" == ?*/. ]]; do
                if [[ "$file" == */. ]]; then file="${file%.}"; fi
                file="${file%/}"
            done
            webtob_input_note "$file" "$root_label"
            # A path with .. is read as the folder it leads to, so that / is not searched as /.. either.
            if [[ ! -L "$file" && "$file/" == */../* ]] && physical="$(webtob_physical_directory "$file")"; then
                file="$physical"
                webtob_input_note "$file" "위 서비스 루트의 실제 경로"
            fi
            for scanned_root in ${scanned_roots[@]+"${scanned_roots[@]}"}; do
                [[ -L "$file" || ! "$file" -ef "$scanned_root" ]] || continue 2
            done
            if [[ -L "$file" ]]; then
                links=$((links+1)); unavailable=$((unavailable+1)); webtob_input_note "$file" "심볼릭 링크"
            elif [[ "$file" != /* || ! -d "$file" || "$file" == / ]] ||
                 ! command_exec find "$file" -type l -print0 > "$tmp/links" 2>/dev/null; then
                unavailable=$((unavailable+1)); webtob_input_note "$file" "링크 조회 불가"
            else
                roots=$((roots+1))
                scanned_roots+=("${file%/}")
                while IFS= read -r -d '' value; do
                    links=$((links+1)); webtob_input_note "$value" "링크"
                done < "$tmp/links"
            fi
        else
            if value=$(webtob_alias_facts active_alias "$1" "$tmp") && [[ "$value" =~ ^[01]$ ]]; then
                checked=$((checked+1)); enabled=$((enabled+value)); configs+=("$1")
                if (( value )); then webtob_input_note "$1" "별칭 사용"; fi
                webtob_config_details alias "$1" "$tmp"
                if [[ -n "$installed_base" ]]; then
                    linked="$(webtob_linked_paths "$tmp/config")" || linked="연결 경로 설정: 해석 불가"
                    if [[ -n "$linked" ]]; then
                        while IFS= read -r value; do
                            webtob_input_note "$1" "$value (연결된 경로 확인 필요)"
                        done <<< "$linked"
                    fi
                fi
            else
                partial=$((partial+1)); webtob_input_note "$1" ""
            fi
            shift
        fi
    done
    if (( several_nodes )); then
        unavailable=$((unavailable+1)); details+=$'\n- 여러 NODE: 다른 서버의 서비스 루트는 그 서버에서 확인해야 함'
    fi
    if ((enabled)); then verdict=VULNERABLE
    elif [[ -z "$linked" ]] && (( checked && roots && !partial && !links && !unavailable )); then verdict=GOOD; fi
    # Every configured DOCROOT must be one of the scanned roots.
    if [[ "$verdict" == GOOD ]]; then
        # An unset DOCROOT serves <install>/docs.
        default_root="<default>"
        for value in "${WEBTOB_HOME:-}" "${WEBTOB6_HOME_PATH:-}" "${WEBTOBDIR:-}"; do
            [[ -z "$value" ]] || { default_root="${value%/}/docs"; break; }
        done
        for file in ${configs[@]+"${configs[@]}"}; do
            webtob_snapshot "$file" "$tmp/config" && format=$(webtob_format "$file" "$tmp/config") || { verdict=MANUAL; break; }
            if [[ "$format" == text ]]; then
                webtob_text DOCROOT "" "$tmp/config" > "$tmp/found" || { verdict=MANUAL; break; }
                CIIP_WEB_ROOT="$default_root" awk -F '\t' '
                    BEGIN { fallback=ENVIRON["CIIP_WEB_ROOT"] }
                    { print }
                    $1=="NODE" && $3=="@" { nodes[$2]=1 }
                    $1=="NODE" && $3=="DOCROOT" { set[$2]=1 }
                    END { for (n in nodes) if (!(n in set)) print "NODE\t" n "\tDOCROOT\t" fallback }' "$tmp/found" > "$tmp/rows"
            else
                webtob_query roots "$format" "$tmp/config" > "$tmp/roots" || { verdict=MANUAL; break; }
                CIIP_WEB_ROOT="$default_root" awk '{print "VHOST\t-\tDOCROOT\t" ($0=="docs" ? ENVIRON["CIIP_WEB_ROOT"] : $0)}' "$tmp/roots" > "$tmp/rows"
            fi
            while IFS= read -r value; do
                [[ -z "$installed_base" || "$value" == /* ]] || value="$installed_base/$value"
                matched=0
                for scanned_root in ${scanned_roots[@]+"${scanned_roots[@]}"}; do
                    [[ "$value" == "$scanned_root" || "$value" == "$scanned_root/"* || "$value" -ef "$scanned_root" ]] && matched=1
                done
                (( matched )) || verdict=MANUAL
            done < <(awk -F '\t' '$3=="DOCROOT" {sub(/\/$/,"",$4); print $4}' "$tmp/rows")
        done
    fi
    printf '%s %d %d %d %d %d %d%s\n' "$verdict" "$checked" "$enabled" "$partial" "$roots" "$links" "$unavailable" "$details"
)

ITEM_ID="WEB-12"
ITEM_NAME="웹 서비스 링크 사용 금지"
GUIDELINE_PURPOSE="무분별한 심볼릭 링크, 별칭(aliases) 등을 제거하여 허용하지 않은 경로에서의 접근을 차단해 경로 검증을 우회한 시스템 파일 접근을 방지하기 위함"
GUIDELINE_THREAT="보안상 민감한 내용이 포함되어 있는 파일이 악의적인 사용자에게 노출될 경우 침해 사고로 이어질 위험이 존재함 접근을 허용한 웹 디렉터리 내에 서버의 다른 디렉터리나 파일들에 접근할 수 있는 심볼릭 링크, aliases, 바로가기 등이 존재하는 경우 해당 링크를 통해 허용하지 않은 다른 디렉터리에 액세스할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="심볼릭 링크,aliases, 바로가기 등의 링크 사용을 허용하지 않는 경우"
GUIDELINE_CRITERIA_BAD="심볼릭 링크,aliases, 바로가기 등의 링크 사용을 허용하는 경우"
GUIDELINE_REMEDIATION="웹 서비스 링크 사용 제한 설정"

# 운영 설정 파일과 서비스 루트를 함께 지정합니다. 루트마다 --document-root PATH를 사용합니다.
root_label="지정한 서비스 루트"
installed_base="" several_nodes=0
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
    if webtob_installed_config; then
        roots_status=0
        installed_roots="$(webtob_installed_roots)" || roots_status=$?
        if (( roots_status != 1 )); then
            installed_base="${WEBTOBDIR%/}" root_label="http.m의 서비스 루트"
            if (( roots_status == 2 )); then several_nodes=1; fi
            while IFS= read -r root; do set -- "$@" --document-root "$root"; done <<< "$installed_roots"
        fi
    fi
fi
result="MANUAL"
status="수동진단"
summary="운영 설정 파일과 서비스 루트 경로를 지정하세요."
evidence="- 설정 및 서비스 루트: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if [[ $# -gt 0 ]] && scan="$(inspect_evidence WebtoB "$@" 2>/dev/null)"; then
    read -r result checked enabled incomplete roots links roots_incomplete <<< "$scan"
    printf -v evidence -- '- 설정: %s개\n- 별칭 사용: %s개\n- 설정 확인 불가: %s개\n- 서비스 루트: %s개\n- 링크: %s개\n- 서비스 루트 확인 불가: %s개' \
        "$checked" "$enabled" "$incomplete" "$roots" "$links" "$roots_incomplete"
    case "$result" in
        MANUAL)
            summary="설정과 서비스 루트가 모두 포함되었는지 확인하고 발견된 링크의 실제 허용 여부를 점검하세요."
            ;;
        GOOD)
            status="양호"
            summary="제공된 운영 설정과 서비스 루트에서 별칭과 심볼릭 링크가 발견되지 않았습니다."
            ;;
        VULNERABLE)
            status="취약"
            summary="제공된 운영 설정에서 웹 경로 별칭을 확인했습니다."
            ;;
    esac
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" 적용된 설정 사본과 점검 범위를 대조하세요."
fi
webtob_append_details "${scan:-}"
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
