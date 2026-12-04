#!/bin/bash
# Audit system-account shells without reporting password fields.

audit_system_account_shells() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/etc/passwd의 시스템 계정 셸을 확인할 수 없습니다."
    local counts
    command_executed="/etc/passwd의 가이드 지정 시스템 계정 셸 분류"

    if counts="$(awk -F: '
        NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ { invalid++; next }
        { records++ }
        $1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ {
            checked++
            if ($7 !~ /^\/(bin\/false|usr\/bin\/false|sbin\/nologin|usr\/sbin\/nologin|dev\/null)$/)
                interactive++
        }
        END { printf "%d:%d:%d:%d", records, checked, interactive, invalid }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local records="${BASH_REMATCH[1]}" checked="${BASH_REMATCH[2]}"
        local interactive="${BASH_REMATCH[3]}" invalid="${BASH_REMATCH[4]}"
        command_result="가이드 지정 시스템 계정 ${checked}개, 로그인 차단 셸 미설정 ${interactive}개, 형식 오류 ${invalid}건"
        if (( interactive > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="로그인이 불필요한 시스템 계정에 로그인 차단 셸이 설정되지 않았습니다."
        elif (( records > 0 && invalid == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="가이드 지정 로컬 시스템 계정에 로그인 차단 셸이 적용되어 있습니다."
        fi
    fi

}
