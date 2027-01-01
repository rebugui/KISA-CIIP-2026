#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-06
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : DB 사용자 계정을 개별적으로 부여하여 사용
# @Description : 공유 계정 사용 유무를 점검하여 개별 계정 사용을 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

diagnose_dbms_account_sharing() {
    local catalog="$1" usage="$2" anchor="${3-SYS}" counts total reviewed shared
    local result="MANUAL" status="수동진단" evidence=""
    local summary="동일한 DB의 전체 계정 조회 및 실제 사용 구분 증적을 지정하세요."

    local usage_input="$usage" reason=""
    if [[ -f "$catalog" && -r "$catalog" ]]; then
        if [[ -f "$usage" && -r "$usage" ]]; then
            dbms_submission "$usage"
        else
            usage_input=/dev/null
            reason="경로 미지정"
            if [[ -n "$usage" ]]; then reason="읽기 실패"; fi
        fi
        if counts="$(CIIP_DBMS_REQUIRED_ANCHORS="$anchor" awk -F '\t' -v missing="$reason" -v bom=$'\xef\xbb\xbf' '
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            index($0, bom) { invalid=1; next }
            { sub(/\r$/, "") }
            FILENAME == ARGV[1] {
                sub(/^[[:blank:]]+/, "")
                sub(/[[:blank:]]+$/, "")
                if ($0 ~ /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/ || $0 == "CIIP:D02") invalid=1
                if ($0 !~ /^CIIP:D02:/) next
                if ($0 ~ /^CIIP:D02:COUNT:[1-9][0-9]*:END$/) {
                    if (count_seen++) invalid=1
                    sub(/^CIIP:D02:COUNT:/, "")
                    sub(/:END$/, "")
                    expected=$0+0
                } else if ($0 ~ /^CIIP:D02:ACCOUNT:.+:END$/) {
                    sub(/^CIIP:D02:ACCOUNT:/, "")
                    sub(/:END$/, "")
                    key="account:" $0
                    if ($0 ~ /[[:cntrl:]]/ || key in accounts) invalid=1
                    accounts[key]=1
                    ordered[++total]=key
                } else {
                    invalid=1
                }
                next
            }
            {
                key="account:" $1
                if (NF != 2 || !(key in accounts) || key in classified ||
                    $2 !~ /^(INDIVIDUAL|SHARED|NON_INTERACTIVE|UNKNOWN)$/) {
                    if (key in classified) repeated[key]=1
                    invalid_usage=1
                    next
                }
                classified[key]=$2
                if ($2 != "UNKNOWN") reviewed++
                if ($2 == "SHARED") shared++
            }
            END {
                if (invalid || count_seen != 1 || expected != total) exit 1
                required_count=split(ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"], required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in accounts)) exit 1
                }
                if (invalid_usage) {
                    for (i=1; i<=total; i++)
                        if (ordered[i] in repeated) print "- 사용 유형 중복 계정: " substr(ordered[i],9)
                    exit 1
                }
                print total, reviewed+0, shared+0
                for (i=1; i<=total; i++) {
                    key=ordered[i]
                    if (missing!="") print "사용 유형 미확인 계정: " substr(key,9)
                    else if (classified[key]=="SHARED") print "공유 계정: " substr(key,9)
                    else if (!classified[key] || classified[key]=="UNKNOWN") print "사용 미확인 계정: " substr(key,9)
                }
            }
        ' /dev/fd/3 /dev/fd/4 3< "$catalog" 4< "$usage_input")"; then
            read -r total reviewed shared <<< "$counts"
            evidence="- 전체 계정: ${total}개"$'\n'"- 사용 확인: ${reviewed}개"$'\n'"- 공유 계정: ${shared}개"
            if [[ -n "$reason" ]]; then
                evidence="- 전체 계정: ${total}개"$'\n'"- 사용 유형 파일: $reason"
            fi
            if [[ "$counts" == *$'\n'* ]]; then
                local line display
                while IFS= read -r line; do
                    ciip_display_name display "$line"
                    evidence+=$'\n'"- $display"
                done <<< "${counts#*$'\n'}"
            fi
            if [[ -n "$reason" ]]; then
                summary="계정별 사용 유형 자료를 지정하세요."
            elif (( shared )); then
                result="VULNERABLE"
                status="취약"
                summary="여러 사람이 같은 DB 로그인 계정을 사용하고 있습니다."
            elif (( reviewed == total )); then
                result="GOOD"
                status="양호"
                summary="전체 DB 계정에서 확인된 사용자 공유 로그인이 없습니다."
            else
                summary="사용 유형을 확인하지 못한 계정의 실제 접근 기록을 검토하세요."
            fi
        else
            summary="계정 조회 오류, 증적의 범위와 행 수, 사용 유형 파일의 중복 또는 불일치를 확인하세요."
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if [[ -z "$usage" ]]; then
            evidence="- 사용 유형 파일: 경로 미지정"
        elif [[ ! -f "$usage" || ! -r "$usage" ]]; then
            evidence="- 사용 유형 파일: 읽기 실패"
        elif ! command -v mysql >/dev/null 2>&1; then
            evidence="- 카탈로그 조회: 확인 불가 (mysql 클라이언트를 PATH에서 찾을 수 없음)"
        elif [[ ! -r "$catalog" || ! -f "$catalog" ]]; then
            evidence="- 카탈로그 조회 결과 파일: 미확보"
        else
            evidence="- 카탈로그 행과 사용 유형 파일: 형식·건수 대조 미완료"
        fi
    fi

    if [[ "$result" == MANUAL && "${counts:-}" == "- 사용 유형 중복 계정: "* ]]; then
        evidence+=$'\n'"$counts"
    fi
    if [[ -n "${mysql_query_note:-}" ]]; then evidence+=$'\n'"- 카탈로그: $mysql_query_note"; fi
    if [[ "${mysql_submitted_catalog:-}" == 1 ]]; then
        evidence+="${evidence:+$'\n'}- DBA 제출 계정 목록: 접속 대상·서버 UUID·전체 행 수 확인"
    fi
    if ! command -v mysql >/dev/null 2>&1; then evidence+=$'\n- mysql: 명령 없음'; fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}


if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    mysql_print_account_export
    exit
fi

ITEM_ID="D-06"
ITEM_NAME="DB 사용자 계정을 개별적으로 부여하여 사용"
SEVERITY="중"

GUIDELINE_PURPOSE="사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함"
GUIDELINE_THREAT="DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="사용자별 계정을 사용하고 있는 경우"
GUIDELINE_CRITERIA_BAD="공용 계정을 사용하고 있는 경우"
GUIDELINE_REMEDIATION="사용자별 계정 생성 및 권한 부여"

# 실제 로그인 기록 및 승인 내역의 사용자@호스트<TAB>사용 유형 증적을 지정합니다.
# 사용 유형은 INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN 중 하나입니다.
with_mysql_login_inventory \
    "${CIIP_MYSQL_ACCOUNT_USAGE_EVIDENCE:-}" diagnose_dbms_account_sharing ""
