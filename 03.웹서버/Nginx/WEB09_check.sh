#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-09
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 웹 서비스 프로세스 권한 제한
# @Description : 웹 서비스 프로세스의 권한 제한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_account_admin.sh" || exit 1

collect_web_processes() {
    local entry
    for entry in /proc/[0-9]*/status; do
        [[ -r "$entry" ]] || continue
        awk -v names=" $* " '
            /^Name:/ {
                name=$2
                if (!index(names, " " name " ")) exit
            }
            /^Pid:/ { pid=$2 }
            /^PPid:/ { parent=$2 }
            /^Uid:/ { uid=$3 }
            END {
                if (pid && parent != "") print pid, parent, (uid == "" ? "unknown" : uid), name
            }
        ' "$entry" 2>/dev/null || continue
    done
}

diagnose_web_worker_account() {
    local product="$1" approved_uid="$2"
    shift 2
    local processes counts workers root_workers unknown unapproved
    local source_label="ps (PID, parent PID, effective UID and command); read-only account/group/sudo policy"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="현재 프로세스 범위에서 ${product} 요청 처리 프로세스의 권한을 확인할 수 없습니다."

    ! type command_ran >/dev/null 2>&1 || command_ran "ps -e -o pid= -o ppid= -o uid= -o comm="
    if ! processes="$(LC_ALL=C ps -e -o pid= -o ppid= -o uid= -o comm= 2>/dev/null)"; then
        ! type command_ran >/dev/null 2>&1 || command_ran "awk (PID, PPID, UID, Name) /proc/*/status"
        processes="$(collect_web_processes "$@")"
        source_label="Linux /proc process status (PID, parent PID, effective UID and name); read-only account/group/sudo policy"
    fi

    counts="$(awk -v names=" $* " -v approved="$approved_uid" '
        {
            name=$4
            sub(/^.*\//, "", name)
            if (NF != 4 || !index(names, " " name " ") ||
                $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/) next
            command[$1]=name
            parent[$1]=$2
            uid[$1]=$3
        }
        END {
            # A process with its own same-named children is a master (e.g. after USR2).
            for (pid in command) {
                if ((parent[pid] in command) && command[parent[pid]] == command[pid]) master[parent[pid]]=1
            }
            for (pid in command) {
                if (pid in master) continue
                parent_pid=parent[pid]
                if (!(parent_pid in command) || command[parent_pid] != command[pid]) continue
                workers++
                if (uid[pid] !~ /^[0-9]+$/) unknown++
                else if (uid[pid]+0 == 0) root_workers++
                else if (approved !~ /^[1-9][0-9]*$/ || "uid:" uid[pid] != "uid:" approved) unapproved++
            }
            print workers+0, root_workers+0, unknown+0, unapproved+0
        }
    ' <<< "$processes")"
    read -r workers root_workers unknown unapproved <<< "$counts"
    evidence="요청 처리 프로세스 ${workers}개, 유효 UID 0 ${root_workers}개, UID 확인 불가 ${unknown}개, 승인 여부 확인 필요 ${unapproved}개"
    if (( root_workers )); then
        result="VULNERABLE"
        status="취약"
        summary="${product} 요청 처리 프로세스가 유효 UID 0으로 실행 중입니다."
    elif (( workers && ! unknown && ! unapproved )); then
        result="GOOD"
        status="양호"
        summary="확인한 ${product} 요청 처리 프로세스가 승인된 전용 UID로 실행 중입니다."
    elif (( workers && unapproved )); then
        summary="${product} 요청 처리 프로세스에 적용되는 승인된 전용 UID와 실행 계정의 권한을 확인하세요."
    fi

    if [[ "$result" == GOOD ]]; then
        local admin=0
        web_account_admin_state "$approved_uid" || admin=$?
        evidence+=" 점검 범위: 로컬 계정·그룹·sudo 설정. doas·polkit·capabilities 등 다른 권한 경로는 확인하지 않았습니다."
        case "$admin" in
            0) evidence+=", sudo 규칙 해당 없음" ;;
            1)
                result="VULNERABLE" status="취약"
                summary="${product} 실행 계정에 sudo 전체 명령 실행 권한이 있습니다."
                evidence+=", sudo 전체 명령 허용"
                ;;
            *)
                result="MANUAL" status="수동진단"
                summary="${product} 실행 계정의 그룹·sudo 권한을 확정할 수 없습니다(읽기 불가, 복잡한 규칙, 외부 계정 저장소 등). 직접 확인하세요."
                evidence+=", 관리자 권한 확인 불완전"
                ;;
        esac
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "$(command_report '프로세스 조회 불가')" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="WEB-09"
ITEM_NAME="웹 서비스 프로세스 권한 제한"
GUIDELINE_PURPOSE="웹 프로세스가 웹 서비스 운영에 필요한 최소한의 권한만을 갖도록 제한함으로써 웹 사이트 방문자가 웹 서비스의 취약점을 이용해 시스템에 대한 어떤 권한도 획득할 수 없도록하여 침해 사고 발생 시 피해 범위 확산을 방지하기 위함"
GUIDELINE_THREAT="웹 프로세스 권한을 제한하지 않은 경우, 웹 사이트 방문자가 웹 서비스의 취약점을 이용하여 시스템 권한을 획득할 수 있으며, 웹 취약점을 통해 접속 권한을 획득한 경우에는 관리자 권한을 획득하여 서버에 접속 후 정보의 변경, 훼손 및 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정이 아닌 운영에 필요한 최소한의 권한을 가진 별도의 계정으로 구동되고 있는 경우"
GUIDELINE_CRITERIA_BAD="웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정으로 구동되고 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 프로세스 구동 시 관리자 권한이 아닌 운영에 필요한 최소한의 권한을 가진 계정으로 구동 설정"

diagnose_web_worker_account Nginx "${CIIP_NGINX_WORKER_UID:-}" nginx
