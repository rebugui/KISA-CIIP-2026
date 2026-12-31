#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-09
# @Category    : Server
# @Platform    : Tomcat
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
source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1

# Print every non-root worker UID with 1 when it owns a directory of its instance. Any user
# can write any path in a command line, but only an owned directory ties the UID to it.
other_worker_uids() {
    local rows uid path dir owned=" " unowned=" "
    local -a web_source=(ps -e -ww -o uid= -o args=)
    rows=$(ciip_web_filter awk '
        {
            executable=$2
            sub(/^.*\//, "", executable)
            if ($1 !~ /^[0-9]+$/ || $1 ~ /^0+$/ || executable !~ /^(java$|jsvc)/) next
            path=""; bootstrap=0
            for (i=3; i<=NF; i++) {
                if ($i ~ /^-Dcatalina[.]base=.+/) path=substr($i, index($i, "=")+1)
                if ($i == "org.apache.catalina.startup.Bootstrap") bootstrap=1
            }
            if (path != "" && bootstrap) print $1 "\t" path
        }
    ' 2>/dev/null) || return 1
    while IFS=$'\t' read -r uid path; do
        [[ -n "$uid" && "$owned" != *" $uid "* ]] || continue
        for dir in "$path" "$path/logs" "$path/work" "$path/temp"; do
            web_source=(ls -Lnd "$dir")
            if [[ "$(ciip_web_filter awk 'NR==1 && $1 ~ /^d/ { print $3 }' 2>/dev/null)" == "$uid" ]]; then
                owned+="$uid "
                continue 2
            fi
        done
        if [[ "$unowned" != *" $uid "* ]]; then unowned+="$uid "; fi
    done <<< "$rows"
    for uid in $owned; do printf '%s 1\n' "$uid"; done
    for uid in $unowned; do
        if [[ "$owned" != *" $uid "* ]]; then printf '%s 0\n' "$uid"; fi
    done
}

diagnose_vendor_web_worker_account() {
    local product="$1" approved_uid="$2" counts observed=0 root_workers other
    local root_jsvc=0 unresolved=0 controllers details=""
    local -a columns=(-o args=)
    local result="MANUAL" status="수동진단" evidence="- 요청 처리 프로세스: 확인 불가 (ps 조회 실패)"
    local summary="서비스가 구동 중인 호스트에서 실행 계정과 승인된 전용 UID를 확인하세요."

    if [[ "$product" == WebtoB ]]; then
        columns=(-o stat= -o comm=)
    fi
    local -a web_source=(ps -e -ww -o uid= "${columns[@]}")
    if counts="$(ciip_web_filter awk '
            {
                executable=$2
                sub(/^.*\//, "", executable)
                if (product == "WebtoB") {
                    if ($2 ~ /^[ZXx]/) next
                    if (!(NF == 4 && $3 == "WebtoB" && $4 ~ /^Engine-[0-9]+$/) &&
                        !(NF == 3 && (tolower($3) ~ /^hth[0-9]*$/ || $3 == "webtob"))) next
                    if ($2 !~ /^[A-Za-z]/) {
                        observed++
                        other++
                        next
                    }
                } else if (product == "JEUS") {
                    if (executable != "java") next
                    home=bootstrap=0
                    for (i=3; i<=NF; i++) {
                        if ($i ~ /^-Djeus[.]home=.+/) home=1
                        if ($i == "jeus.server.ServerBootstrapper" ||
                            $i == "jeus.server.admin.MasterServerBootstrapper") bootstrap=1
                    }
                    if (!home || !bootstrap) next
                } else if (product == "Tomcat") {
                    if (executable != "java" && executable !~ /^jsvc/) next
                    home=bootstrap=0
                    for (i=3; i<=NF; i++) {
                        if ($i ~ /^-Dcatalina[.]base=.+/) home=1
                        if ($i == "org.apache.catalina.startup.Bootstrap") bootstrap=1
                    }
                    if (!home || !bootstrap) next
                } else {
                    next
                }
                observed++
                if (product=="Tomcat") {
                    label=($1 !~ /^[0-9]+$/ ? "확인 불가" : $1)
                    match_state=(approved !~ /^[1-9][0-9]*$/ ? "미지정" : ($1==approved ? "일치" : "불일치"))
                    lines[observed]="- " (executable ~ /^jsvc/ ? "jsvc" : "JVM") " UID=" label ", 승인 UID 대조: " match_state
                }
                if ($1 ~ /^0+$/) { root_workers++; if (executable ~ /^jsvc/) root_jsvc++ }
                else if ($1 !~ /^[0-9]+$/ || approved !~ /^[1-9][0-9]*$/ || $1 != approved)
                    other++
            }
            END {
                print observed+0, root_workers+0, other+0, root_jsvc+0
                for (i=1;i<=observed;i++) if (i in lines) print lines[i]
            }
        ' "product=$product" "approved=$approved_uid" - 2>/dev/null)"; then
        read -r observed root_workers other root_jsvc <<< "$counts"
        if [[ "$counts" == *$'\n'* ]]; then details=$'\n'"${counts#*$'\n'}"; fi
        # A root jsvc whose own child is also jsvc is the controller, not a request worker.
        if [[ "$product" == Tomcat ]] && (( root_jsvc && observed > root_jsvc )); then
            web_source=(ps -e -ww -o pid= -o ppid= -o uid= -o args=)
            if controllers="$(ciip_web_filter awk '
                    $4 ~ /(^|\/)jsvc[^\/]*$/ && $0 ~ / -Dcatalina[.]base=./ &&
                    $0 ~ /org[.]apache[.]catalina[.]startup[.]Bootstrap/ {
                        parent[$1]=$2; uid[$1]=$3
                    }
                    END {
                        for (pid in parent) if (parent[pid] in parent) master[parent[pid]]=1
                        for (pid in master) if (uid[pid] ~ /^0+$/) n++
                        print n+0
                        for (pid in parent) if (pid ~ /^[0-9]+$/ && uid[pid] ~ /^[0-9]+$/)
                            print "- jsvc PID=" pid ", UID=" uid[pid] ((pid in master) ? " (상위)" : "")
                    }
                ' 2>/dev/null)"; then
                if [[ "$controllers" == *$'\n'* ]]; then
                    details+=$'\n'"${controllers#*$'\n'}"
                    controllers=${controllers%%$'\n'*}
                fi
                observed=$((observed - controllers)) root_workers=$((root_workers - controllers))
            elif (( root_workers == root_jsvc )); then
                unresolved=1
            fi
        fi
        evidence="- 요청 처리 프로세스: ${observed}개
- 유효 UID 0: ${root_workers}개
- 전용 UID 확인 필요: ${other}개$details"
        if (( unresolved )); then evidence+=$'\n- jsvc 제어 프로세스: 확인 불가'; fi
        if (( root_workers && !unresolved )); then
            result="VULNERABLE"
            status="취약"
            summary="${product} 요청 처리 프로세스가 유효 UID 0으로 실행 중입니다."
        elif (( observed && ! other && !unresolved )); then
            result="GOOD"
            status="양호"
            summary="확인한 ${product} 요청 처리 프로세스가 승인된 전용 UID로 실행 중입니다."
        fi
    fi

    # Administrator rights do not depend on the approval.
    if [[ "$result" != VULNERABLE ]] && (( observed )); then
        local admin approved=0 queried=0 uid confirmed candidates=""
        if [[ "$result" == GOOD ]]; then approved=1 candidates="$approved_uid 1"
        elif ! candidates="$(other_worker_uids)"; then
            candidates=""
            evidence+=$'\n- sudo 규칙: 조회하지 않음 (프로세스 재조회 실패)'
        fi
        while read -r uid confirmed; do
            [[ -n "$uid" ]] || continue
            if [[ "$confirmed" != 1 ]]; then
                evidence+=$'\n'"- UID $uid sudo 규칙: 조회하지 않음 (프로세스 인자에 적힌 폴더가 이 계정 소유가 아님)"
                continue
            fi
            queried=1 admin=0
            web_account_admin_state "$uid" || admin=$?
            case "$admin" in
                0) evidence+=$'\n'"- UID $uid sudo 규칙: 해당 없음" ;;
                1)
                    result="VULNERABLE" status="취약"
                    summary="${product} 실행 계정에 sudo 전체 명령 실행 권한이 있습니다."
                    evidence+=$'\n'"- UID $uid sudo 규칙: 전체 명령 허용"
                    ;;
                *)
                    if (( approved )); then
                        result="MANUAL" status="수동진단"
                        summary="${product} 실행 계정의 그룹·sudo 권한을 확정할 수 없습니다(읽기 불가, 복잡한 규칙, 외부 계정 저장소 등). 직접 확인하세요."
                    fi
                    evidence+=$'\n'"- UID $uid 관리자 권한: 확인 불가 (그룹 또는 sudo 권한 미확인)"
                    ;;
            esac
        done <<< "$candidates"
        if (( queried )); then
            evidence+=$'\n- 확인 범위: 로컬 계정·그룹·sudo 설정 (doas·polkit·capabilities 등 미확인)'
        fi
    fi

    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_processes Tomcat
    fi
    if ciip_reference_begin; then
        local login_line login_uid login_shell login_seen=" "
        while IFS= read -r login_line; do
            [[ "$login_line" =~ ^-\ (JVM|jsvc)\ UID=([0-9]+), ]] || continue
            login_uid=${BASH_REMATCH[2]}
            [[ "$login_seen" != *" $login_uid "* ]] || continue
            login_seen+="$login_uid "
            if ! login_shell=$(command_exec awk -F: -v id="$login_uid" '
                NF==7 && $3==id {print ($7=="" ? "미지정" : $7); found=1}
                END {if (!found) print "로컬 계정 없음"}' /etc/passwd 2>/dev/null); then
                login_shell="확인 불가"
            fi
            evidence+=$'\n'"- 참고 UID $login_uid 로그인 셸: ${login_shell:-확인 불가}"
        done <<< "${details:-}"
        ciip_reference_end
    else
        evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="WEB-09"
ITEM_NAME="웹 서비스 프로세스 권한 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="웹 프로세스가 웹 서비스 운영에 필요한 최소한의 권한만을 갖도록 제한함으로써 웹 사이트 방문자가 웹 서비스의 취약점을 이용해 시스템에 대한 어떤 권한도 획득할 수 없도록하여 침해 사고 발생 시 피해 범위 확산을 방지하기 위함"
GUIDELINE_THREAT="웹 프로세스 권한을 제한하지 않은 경우, 웹 사이트 방문자가 웹 서비스의 취약점을 이용하여 시스템 권한을 획득할 수 있으며, 웹 취약점을 통해 접속 권한을 획득한 경우에는 관리자 권한을 획득하여 서버에 접속 후 정보의 변경, 훼손 및 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정이 아닌 운영에 필요한 최소한의 권한을 가진 별도의 계정으로 구동되고 있는 경우"
GUIDELINE_CRITERIA_BAD="웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정으로 구동되고 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 프로세스 구동 시 관리자 권한이 아닌 운영에 필요한 최소한의 권한을 가진 계정으로 구동 설정"

diagnose_vendor_web_worker_account Tomcat "${CIIP_TOMCAT_SERVICE_UID:-}"
