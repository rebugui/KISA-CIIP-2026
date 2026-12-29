#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-04
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 웹 서비스 디렉터리 리 스팅 방지 설정
# @Description : 디렉터리 리스팅 기능 차단 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================


set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/apache.sh" || exit 1


ITEM_ID="WEB-04"
ITEM_NAME="웹 서비스 디렉터리 리 스팅 방지 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="웹 서버에 대한 디렉터리 리스 팅 기능을 차단하여 디렉터리 내의 모든 파일에 대한 접근 및 정보 노출을 차단하기 위함"
GUIDELINE_THREAT="디렉터리 리스 팅 기능이 차단되지 않은 경우, 비인가자가 해당 디렉터리 내의 모든 파일의 리스트 확인 및 접근이 가능하고, 웹 서버의 구조 및 백업 파일이나 소스 파일 등 공개되면 안 되는 중요 파일들이 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="디렉터리 리스팅이 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="디렉터리 리스팅이 설정된 경우"
GUIDELINE_REMEDIATION="디렉터리 리스팅 기능 차단 설정"

result="MANUAL"
status="수동진단"
summary="실제 Apache 설정과 디렉터리별 목록 노출을 확인하세요."
evidence="- Apache 모듈 목록: 확인 불가 (조회 실패 또는 출력 형식 불일치)"
options=(-M)
config="${CIIP_APACHE_CONFIG:-}"
if [[ -n "$config" ]]; then
    if [[ "$config" == /* && -f "$config" && -r "$config" ]]; then
        options+=(-f "$config")
    else
        options=()
        evidence="- Apache 설정 파일: 확인 불가 (절대 경로 또는 읽기 권한 확인 필요)"
    fi
fi

if (( ${#options[@]} )); then
    executable="$(apache_inspection_executable)" || executable=""
    if [[ -z "$executable" ]]; then evidence="- Apache 설정 조회 도구: 명령 없음"; fi
    if [[ -n "$executable" ]] &&
        modules="$(command_exec LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" &&
        grep -Eq '^Loaded Modules:[[:blank:]]*$' <<< "$modules" &&
        grep -Eq '^[[:blank:]]+core_module[[:blank:]]+\(static\)' <<< "$modules"; then
        if grep -Eq '^[[:blank:]]+autoindex_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
            evidence="- autoindex_module: 로드됨"
            summary="포함 설정과 디렉터리별 Options 및 .htaccess의 유효 설정을 확인하세요."
        elif grep -Eq '^[[:blank:]]+proxy_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
            evidence="- autoindex_module: 미로드
- proxy_module: 로드됨"
            summary="프록시 경로와 백엔드 응답에서 디렉터리 목록 노출 여부를 확인하세요."
        else
            result="GOOD"
            status="양호"
            evidence="- autoindex_module: 미로드"
            summary="조회한 Apache 설정에서 디렉터리 목록 생성 모듈이 로드되지 않습니다."
        fi
    fi
fi

if (( $# )); then
    # A supplied response needs positive listing evidence for a vulnerable result.
    if scan="$(web_index "$@" 2>/dev/null)" &&
        [[ "$scan" == VULNERABLE ]]; then
        result="VULNERABLE"
        status="취약"
        evidence+=$'\n- 제출 응답의 파일 목록 노출: HTTP 200 응답에서 테스트 파일 목록 확인'
        summary="수집한 디렉터리 응답에 파일 목록이 노출됩니다."
    else
        result="MANUAL"
        status="수동진단"
        evidence+=$'\n- 제출 응답의 파일 목록 노출: 확인 불가'
        summary="제출한 응답에서 파일 목록 노출을 확인하지 못했습니다. 디렉터리별 목록 차단 상태를 확인하세요. 압축·분할 전송은 해제하고 완전한 HTTP 200 응답과 목록의 파일명을 제출하세요."
    fi
fi

if [[ "$result" == GOOD ]] && apache_other_instance; then
    evidence+=$'\n- 확인 범위: 다른 Apache 인스턴스 확인 필요'
    result="MANUAL" status="수동진단"
    summary="실행 중이거나 구성된 다른 Apache 인스턴스를 확인하지 않았습니다. 대상 설정을 CIIP_APACHE_CONFIG로 지정해 점검하세요."
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
