#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-07
# @Category    : Unix Server
# @Platform    : Solaris
# @Severity    : 하
# @Title       : 불필요한 계정 제거
# @Description : 로컬 계정의 업무상 승인 여부와 로그인 기록 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-07"
ITEM_NAME="불필요한 계정 제거"

GUIDELINE_PURPOSE="불필요한 계정이 존재하는지 점검하여 관리되지 않은 계정에 의한 침입에 대비하는지 확인하기 위함"
GUIDELINE_THREAT="로그인이 가능하고 현재 사용하지 않는 불필요한 계정은 사용 중인 계정보다 상대적으로 관리가 취약하여 공격자의 목표가 되어 계정이 탈취될 수 있는 위험이 존재함(퇴직, 전직, 휴직 등의 사유 발생 시 즉시 권한을 회수하는 것을 권고 함)"
GUIDELINE_CRITERIA_GOOD="불필요한 계정이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="시스템에 존재하는 계정 확인 후 불필요한 계정 제거하도록 설정"

diagnose() {
    local account_file="${CIIP_SOLARIS_PASSWD_FILE:-/etc/passwd}"
    local policy="${CIIP_UNIX_APPROVED_LOCAL_ACCOUNTS:-}" policy_input=/dev/null
    local history="" history_available=false counts total candidates matched excess valid_policy
    local result="MANUAL" status="수동진단" evidence=""
    local summary="로컬 계정의 업무상 필요 여부를 기관 승인 목록과 대조하세요."

    command_none "last 명령과 읽을 수 있는 로컬 계정 파일 없음"
    if [[ -n "$policy" && -f "$policy" && -r "$policy" ]]; then
        policy_input="$policy"
    fi
    if command -v last >/dev/null 2>&1 && history=$(command_exec LC_ALL=C last -n 1000 2>/dev/null); then
        history_available=true
    else
        history=""
    fi

    if [[ -f "$account_file" && -r "$account_file" ]] &&
        counts=$(command_exec LC_ALL=C awk -F: '
            FILENAME == ARGV[1] {
                sub(/\r$/, "")
                if ($0 == "") next
                if ($0 ~ /[[:space:]:]/ || ("name:" $0) in approved) policy_invalid=1
                approved["name:" $0]=1
                entries++
                next
            }
            FILENAME == ARGV[2] {
                if (split($0, fields, /[[:space:]]+/) >= 3) history["name:" fields[1]]=1
                next
            }
            NF != 7 || $1 == "" || $1 ~ /[[:space:]]/ || $3 !~ /^[0-9]+$/ || seen[$1]++ {
                invalid=1
                next
            }
            {
                key="name:" $1
                total++
                if (!(key in approved)) missing[++excess]=$1
                if ($3+0 >= 100 && $3+0 != 60001 && $3+0 != 60002 && $3+0 != 65534 &&
                    $7 !~ /(^|\/)(nologin|false)$/) {
                    candidate[++candidates]=$1
                    if (key in history) matched++
                    else unmatched[++unseen]=$1
                }
            }
            END {
                if (invalid || !total) exit 1
                print total, candidates+0, matched+0, excess+0, (entries>0 && !policy_invalid)
                for (i=1; i<=candidates; i++) print "candidate:" candidate[i]
                for (i=1; i<=unseen; i++) print "unseen:" unmatched[i]
                if (entries && !policy_invalid) for (i=1; i<=excess; i++) print "missing:" missing[i]
            }
        ' /dev/fd/3 /dev/fd/4 /dev/fd/5 3< "$policy_input" 4<<< "$history" 5< "$account_file"); then
        read -r total candidates matched excess valid_policy <<< "$counts"
        local kind item shown candidate_list="" unseen_list="" missing_list=""
        while IFS=: read -r kind item; do
            ciip_display_name shown "$item"
            case "$kind" in
                candidate) candidate_list+="${candidate_list:+, }$shown" ;;
                unseen) unseen_list+="${unseen_list:+, }$shown" ;;
                missing) missing_list+=$'\n'"  - $shown" ;;
            esac
        done <<< "$counts"
        evidence="- 로컬 계정: ${total}개"$'\n'"- 일반 로그인 후보: ${candidates}개"
        [[ -z "$candidate_list" ]] || evidence+=" ($candidate_list)"
        if [[ "$history_available" == true ]]; then
            evidence+=$'\n'"- 최근 1000개 이내 last 기록에서 일치: ${matched}개"
            [[ -z "$unseen_list" ]] || evidence+=$'\n'"- 이름이 일치하는 last 기록이 없는 후보: $unseen_list"
        else
            evidence+=$'\n'"- last: 조회 불가"
        fi
        if (( valid_policy )); then
            evidence+=$'\n'"- 승인 목록에 없는 계정: ${excess}개"
            if (( excess )); then
                evidence+="$missing_list"
                result="VULNERABLE"
                status="취약"
                summary="기관의 승인 목록에 없는 로컬 계정이 있습니다."
            else
                result="GOOD"
                status="양호"
                summary="모든 로컬 계정이 기관의 승인 목록에 포함되어 있습니다."
            fi
        elif [[ -n "$policy" ]]; then
            summary="승인 목록을 읽을 수 있는지 확인하고 계정명을 중복 없이 한 줄에 하나씩 지정하세요."
        fi
    else
        evidence="- 로컬 계정: 조회 불가 또는 형식 오류"
        summary="로컬 계정 파일을 읽을 수 있는지와 계정 행 형식을 확인하세요."
    fi

    if [[ "$result" == GOOD && -n "${CIIP_SOLARIS_PASSWD_FILE:-}" ]]; then
        result="MANUAL"
        status="수동진단"
        summary="환경변수로 지정한 대체 파일을 읽었습니다($account_file). 실제 시스템 설정을 확인하세요."
    fi
    if [[ "$result" == GOOD ]] && ciip_external_account_source passwd; then
        result="MANUAL"
        status="수동진단"
        summary="외부 계정 저장소를 사용하거나 확인할 수 없어 전체 계정을 확인했다고 볼 수 없습니다. 외부 계정을 추가로 점검하세요."
    fi
    evidence+=$'\n'"- 확인 범위: $account_file (승인 목록: ${policy:-미지정})"
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    return 0
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
