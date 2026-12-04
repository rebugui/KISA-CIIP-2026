#!/bin/bash
# Read-only worker and parent process identity inspection.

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
    local source_label="ps (PID, parent PID, effective UID and command)"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="현재 프로세스 범위에서 ${product} 요청 처리 프로세스의 권한을 확인할 수 없습니다."

    if ! processes="$(LC_ALL=C ps -e -o pid= -o ppid= -o uid= -o comm= 2>/dev/null)"; then
        processes="$(collect_web_processes "$@")"
        source_label="Linux /proc process status (PID, parent PID, effective UID and name)"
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
            for (pid in command) {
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

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "$source_label" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose_vendor_web_worker_account() {
    local product="$1" approved_uid="$2" processes counts observed root_workers other
    local -a columns=(-o args=)
    local result="MANUAL" status="수동진단" evidence=""
    local summary="서비스가 구동 중인 호스트에서 실행 계정과 승인된 전용 UID를 확인하세요."

    if [[ "$product" == WebtoB ]]; then
        columns=(-o stat= -o comm=)
    fi
    if processes="$(LC_ALL=C ps -e -ww -o uid= "${columns[@]}" 2>/dev/null)"; then
        counts="$(awk -v product="$product" -v approved="$approved_uid" '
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
            END { print observed+0, root_workers+0, other+0 }
        ' <<< "$processes")"
        read -r observed root_workers other <<< "$counts"
        evidence="요청 처리 프로세스 ${observed}개, 유효 UID 0 ${root_workers}개, 전용 UID 확인 필요 ${other}개"
        if (( root_workers )); then
            result="VULNERABLE"
            status="취약"
            summary="${product} 요청 처리 프로세스가 유효 UID 0으로 실행 중입니다."
        elif (( observed && ! other )); then
            result="GOOD"
            status="양호"
            summary="확인한 ${product} 요청 처리 프로세스가 승인된 전용 UID로 실행 중입니다."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "ps (effective UID and process identity)" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
