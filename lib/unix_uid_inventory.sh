#!/bin/bash
# Report local duplicate UID evidence without copying account records.

audit_duplicate_local_uids() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/etc/passwd의 로컬 UID 목록을 확인할 수 없습니다."
    local counts
    command_executed="/etc/passwd 전체에서 숫자 UID 중복 집계"

    if counts="$(awk -F: '
        NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ { invalid++; next }
        {
            uid=$3
            sub(/^0+/, "", uid)
            if (uid == "") uid="0"
            if (++seen[uid] == 2) duplicates++
            total++
        }
        END { printf "%d:%d:%d", total, duplicates, invalid }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local total="${BASH_REMATCH[1]}" duplicates="${BASH_REMATCH[2]}" invalid="${BASH_REMATCH[3]}"
        command_result="로컬 계정 레코드 ${total}개, 중복 UID ${duplicates}개, 형식 오류 ${invalid}건"
        if (( duplicates > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="동일한 숫자 UID를 사용하는 로컬 계정 레코드가 있습니다."
        elif (( total > 0 && invalid == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="/etc/passwd에 중복 UID가 없습니다."
        else
            inspection_summary="/etc/passwd의 레코드 형식과 조회 범위를 확인하세요."
        fi
    fi

}
