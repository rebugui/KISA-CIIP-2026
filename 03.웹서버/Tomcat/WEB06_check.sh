#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-06
# @Category    : Web Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 웹 서비스 상위 디렉터리 접근 제한 설정
# @Description : 웹 서비스 상위 디렉터리 접근 제한 설정 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/deployment_scope.sh" || exit 1

ITEM_ID="WEB-06"
ITEM_NAME="웹 서비스 상위 디렉터리 접근 제한 설정"
GUIDELINE_PURPOSE="상위 디렉터리 접근 제한 설정을 통해 비인가자의 특정 디렉터리에 대한 접근 및 열람을 제한하여 중요 파일 및 데이터를 보호하고,Unicode 버그 및 서비스 거부 공격 등을 방지하기 위함"
GUIDELINE_THREAT="상위 디렉터리로 이동하는 것이 가능할 경우 접근하고자하는 디렉터리의 하위 경로에서 상위로 이동하며 정보 탐색이 가능하여 중요 정보가 노출될 위험이 존재함 악의적인 목적을 가진 사용자가 중요 파일 및 디렉터리의 접근이 가능하여 데이터가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="상위 디렉터리 접근 기능을 제거한 경우"
GUIDELINE_CRITERIA_BAD="상위 디렉터리 접근 기능을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="상위 디렉터리 접근 기능 제거 설정"

scope=incomplete
if tomcat_scope_matches context "$@" 2>/dev/null; then scope=complete; fi
result="MANUAL"
status="수동진단"
summary="운영 Context 및 server.xml과 애플리케이션별 링크 설정의 적용 범위를 확인하세요."
evidence="- 링크 허용 설정: 확인 불가"
if scan="$(inspect_tomcat_web_descriptors links "$scope" "$@" 2>/dev/null)"; then
    read -r result checked findings incomplete <<< "$scan"
    tomcat_descriptor_evidence "$scan" "링크 허용 설정" 건
    case "$result" in
        GOOD) status="양호"; summary="검토한 전체 Context 범위에서 상위 경로 접근을 허용하는 링크 설정이 확인되지 않았습니다." ;;
        VULNERABLE) status="취약"; summary="심볼릭 링크를 허용하는 Context 또는 Resources 설정을 확인했습니다." ;;
    esac
fi

# Keep the input used for the verdict separate from the descriptive XML rows.
show_context_settings() {
    local file display facts tag line kind allow aliases extra
    for file in "$@"; do
        ciip_display_name display "$file"
        if ! facts=$(tomcat_facts link-details "$file" 2>/dev/null); then
            evidence+=$'\n'"- $display: Context 판독 불가"
            continue
        fi
        while IFS=$'\t' read -r tag line kind allow aliases extra; do
            [[ "$tag" == LINKINFO ]] || continue
            case "$allow" in
                v) allow=미지정 ;;
                vtrue) allow=켜짐 ;;
                vfalse) allow=꺼짐 ;;
                *) allow="확인 불가" ;;
            esac
            if [[ "$aliases" == v ]]; then aliases=미지정; else aliases=있음; fi
            evidence+=$'\n'"- $display:$line $kind 링크 허용: $allow, 별칭: $aliases"
            if [[ "$extra" == true ]]; then evidence+=", 추가 리소스 있음"; fi
        done <<< "$facts"
    done
}
if (( $# )); then
    show_context_settings "$@"
else
    # An enabled link is a finding wherever it applies. Everything else in this
    # inventory stays reference material, because blocked access cannot be confirmed here.
    evidence="- 판정용 서술자: 미제출
- 링크 허용 설정: 확인 불가 (전체 적용 범위 미확인)"
    context_notes=$(
        source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
        tc_select_base
        if [[ -n "$tc_base" ]] && (( ! tc_ambiguous )); then
            tc_inventory_apps
            evidence="$tc_details"
            show_context_settings ${tc_contexts[@]+"${tc_contexts[@]}"}
            if scan="$(inspect_tomcat_web_descriptors links incomplete ${tc_contexts[@]+"${tc_contexts[@]}"} 2>/dev/null)" &&
                [[ "$scan" == VULNERABLE\ * ]]; then
                read -r result checked findings incomplete <<< "$scan"
                printf '%s\n' "- 링크 허용 설정: ${findings}건"
                printf '%s' "$evidence"
                exit 3
            fi
        else
            evidence="$tc_details"$'\n- Context: 확인 불가 (실행 범위 미확인)'
        fi
        printf '%s' "$evidence"
    ) && collected=0 || collected=$?
    if (( collected == 3 )); then
        result=VULNERABLE status="취약"
        summary="심볼릭 링크를 허용하는 Context 또는 Resources 설정을 확인했습니다."
        evidence="$context_notes"
    elif (( collected == 0 )); then
        evidence+=$'\n- 자동 수집 참고 자료 (판정 제외)\n'"$context_notes"
    else
        evidence+=$'\n- Context 참고 자료: 확인 불가 (목록 조회 실패)'
    fi
fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$@"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
