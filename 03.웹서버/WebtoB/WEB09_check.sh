#!/bin/bash
# @Last Updated: 2026-12-27
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-09 | 웹 서비스 프로세스 권한 제한
# 대상 서비스가 실행 중인 호스트 또는 컨테이너에서 실행합니다.
# CIIP_WEBTOB_SERVICE_UID에 승인된 전용 서비스 계정의 숫자 UID를 지정합니다.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_account_admin.sh" || exit 1
source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

# Read-only worker and parent process identity inspection.

collect_web_processes() {
    local entry
    for entry in /proc/[0-9]*/status; do
        [[ -r "$entry" ]] || continue
        command_value CIIP_WEB_NAMES=" $* " awk '
            BEGIN { names=ENVIRON["CIIP_WEB_NAMES"] }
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


# Print every non-root worker UID with 1 when a root WebtoB manager started it. Any user can
# imitate a process name, but not a root parent with that name.
other_worker_uids() {
    local -a web_source=(ps -e -o pid= -o ppid= -o uid= -o stat= -o comm=)
    ciip_web_filter awk '
        {
            name=$5
            sub(/^.*\//, "", name)
            if (NF == 6 && name == "WebtoB") name=name " " $6
            else if (NF != 5) next
            if (tolower(name) ~ /^wsm[0-9]*$/ || name == "WebtoB Manager") { if ($3 ~ /^0+$/) manager[$1]=1 }
            else if ($4 !~ /^[ZXx]/ && $3 ~ /^[0-9]+$/ && $3 !~ /^0+$/ &&
                (name ~ /^WebtoB Engine-[0-9]+$/ || tolower(name) ~ /^hth[0-9]*$/ || name == "webtob")) {
                uid[$1]=$3; parent[$1]=$2
            }
        }
        END {
            for (pid in uid) { found[uid[pid]]; if (parent[pid] in manager) started[uid[pid]] }
            for (id in found) print id, ((id in started) ? 1 : 0)
        }
    ' 2>/dev/null | LC_ALL=C sort -n
}

diagnose_vendor_web_worker_account() {
    local product="$1" approved_uid="$2" counts observed=0 root_workers other
    local -a columns=(-o args=)
    local result="MANUAL" status="수동진단" evidence=""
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
                    workers[observed+1]=$3 (NF==4 ? " " $4 : "") ", 유효 UID: " ($1 ~ /^[0-9]+$/ ? $1 : "확인 불가")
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
                            $i == "jeus.server.admin.MasterServerBootstrapper" ||
                            $i == "jeus.server.admin.DomainAdminServerBootstrapper") bootstrap=1
                    }
                    if (!home || !bootstrap) next
                } else if (product == "Tomcat") {
                    if (executable != "java") next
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
                if ($1 ~ /^0+$/) root_workers++
                else if ($1 !~ /^[0-9]+$/ || approved !~ /^[1-9][0-9]*$/ || $1 != approved)
                    other++
            }
            END {
                print observed+0, root_workers+0, other+0
                for (i=1;i<=observed;i++) print "- 처리 프로세스: " workers[i]
            }
        ' "product=$product" "approved=$approved_uid" - 2>/dev/null)"; then
        read -r observed root_workers other <<< "$counts"
        printf -v evidence -- '- 요청 처리 프로세스: %s개\n- 유효 UID 0: %s개\n- 전용 UID 확인 필요: %s개' \
            "$observed" "$root_workers" "$other"
        if [[ "$counts" == *$'\n'* ]]; then evidence+=$'\n'"${counts#*$'\n'}"; fi
        if (( root_workers )); then
            result="VULNERABLE"
            status="취약"
            summary="${product} 요청 처리 프로세스가 유효 UID 0으로 실행 중입니다."
        elif (( observed && ! other )); then
            result="GOOD"
            status="양호"
            summary="확인한 ${product} 요청 처리 프로세스가 승인된 전용 UID로 실행 중입니다."
        fi
    else
        evidence="- 요청 처리 프로세스: 조회 불가"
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
                evidence+=$'\n'"- UID $uid sudo 규칙: 조회하지 않음 (root 권한의 WebtoB 관리 프로세스가 시작한 프로세스가 아님)"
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
        web_notes wn_processes WebtoB
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="WEB-09"
ITEM_NAME="웹 서비스 프로세스 권한 제한"
GUIDELINE_PURPOSE="웹 프로세스가 웹 서비스 운영에 필요한 최소한의 권한만을 갖도록 제한함으로써 웹 사이트 방문자가 웹 서비스의 취약점을 이용해 시스템에 대한 어떤 권한도 획득할 수 없도록하여 침해 사고 발생 시 피해 범위 확산을 방지하기 위함"
GUIDELINE_THREAT="웹 프로세스 권한을 제한하지 않은 경우, 웹 사이트 방문자가 웹 서비스의 취약점을 이용하여 시스템 권한을 획득할 수 있으며, 웹 취약점을 통해 접속 권한을 획득한 경우에는 관리자 권한을 획득하여 서버에 접속 후 정보의 변경, 훼손 및 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정이 아닌 운영에 필요한 최소한의 권한을 가진 별도의 계정으로 구동되고 있는 경우"
GUIDELINE_CRITERIA_BAD="웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정으로 구동되고 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 프로세스 구동 시 관리자 권한이 아닌 운영에 필요한 최소한의 권한을 가진 계정으로 구동 설정"

diagnose_vendor_web_worker_account WebtoB "${CIIP_WEBTOB_SERVICE_UID:-}"
