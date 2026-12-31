#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | JEUS | WEB-11 | 웹 서비스 경로 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob_native.sh" || exit 1
source "$SCRIPT_DIR/lib/service_roots.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-11"
ITEM_NAME="웹 서비스 경로 설정"
GUIDELINE_PURPOSE="웹 서비스 영역 내 불필요한 경로를 분리해 웹 서비스의 침해가 시스템 영역으로 확장될 가능성을 최소화하기 위함"
GUIDELINE_THREAT="웹 서비스 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나, 불필요한 경로가 존재할 경우 외부에서 시스템 중요 파일이나 기능에 비인가 접근이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서버 경로를 기타 업무와 영역이 분리된 경로로 설정 및 불필요한 경로가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="웹 서버 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나 불필요한 경로가 있는 경우"
GUIDELINE_REMEDIATION="웹 서버의 경로를 별도의 경로로 변경 및 불필요한 경로 제거 설정"

# 적용 중인 ws_engine.m과 설치 루트(--install-root PATH)를 지정합니다.
# 승인된 운영 DocumentRoot를 --approved-root PATH로 반복 지정합니다.
result="MANUAL"
status="수동진단"
summary="현재 서비스 설정, 설치 루트, 승인된 문서 루트 경로를 확인하세요."
evidence="- 문서 루트: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
root_list="$(mktemp)" || root_list=""
if scan="$(CIIP_ROOT_LIST="$root_list" web_service_roots JEUS "$@" 2>/dev/null)"; then
    read -r result checked violations incomplete <<< "$scan"
    printf -v evidence -- '- 확인한 문서 루트: %s개\n- 기본·미승인 경로: %s개\n- 확인 필요: %s개' "$checked" "$violations" "$incomplete"
    if (( ! $# )); then evidence="- 문서 루트: 입력 없음, 확인 불가"; fi
    if [[ "$scan" == *$'\n'* ]]; then evidence+=$'\n'"${scan#*$'\n'}"; fi
    case "$result" in
        GOOD) status="양호"; summary="제공된 설정의 문서 루트가 승인된 별도 경로로 지정되어 있습니다." ;;
        VULNERABLE) status="취약"; summary="문서 루트가 기본 경로 또는 승인되지 않은 경로로 지정되어 있습니다." ;;
    esac
fi
if [[ -n "$root_list" && -s "$root_list" ]]; then
    folders="" count=0 unread=0
    while IFS= read -r root; do
        [[ -r "$root" && -x "$root" ]] || { unread=1; continue; }
        for entry in "$root"/*/; do
            [[ -d "$entry" ]] || continue
            name="${entry%/}"; name="${name##*/}"; name="${name//[^[:alnum:]._-]/?}"
            count=$((count+1))
            (( count > 20 )) || folders="${folders:+$folders, }$name"
        done
    done < "$root_list"
    (( count <= 20 )) || folders+=" 외 $((count-20))개"
    (( ! unread )) || folders="${folders:+$folders, }일부 경로 확인 불가"
    evidence+=$'\n'"- 문서 루트 바로 아래 폴더: ${folders:-없음}"
    evidence+=$'\n- 확인 범위: 지정한 설정의 문서 루트·별칭 경로만 승인 목록과 비교했으며 하위 폴더의 필요 여부는 점검하지 않았습니다.'
fi
[[ -z "$root_list" ]] || rm -f -- "$root_list"
jeus_engine_notes() {
    local install="${JEUS_WSDIR:-${JEUS_HOME:+$JEUS_HOME/webserver}}" file found=0
    while (( $# )); do
        if [[ "$1" == --install-root ]]; then install=${2:-}; break; fi
        shift
    done
    if [[ "$install" == /* && -d "$install" && ! "$install" -ef / ]]; then
        for file in "${install%/}"/config/ws_engine.m "${install%/}"/ws_engine.m; do
            [[ -f "$file" ]] || continue
            found=1
            webtob_text_notes Docroot "$file"
        done
    fi
    if (( ! found )); then printf '\n- 참고 ws_engine.m: 확인 불가 (설치 설정 미확인)'; fi
}
if ciip_reference_begin; then
    evidence+="$(jeus_engine_notes "$@" 2>/dev/null || printf '\n- 참고 Docroot: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
