#!/bin/bash

audit_unix_time_sync() {
    local config="$1" sources count service_state
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="활성 시각 동기화 방식과 선택된 소스가 기관 기준에 부합하는지 확인하세요."
    command_executed="$*; ntpq -pn 127.0.0.1; awk로 $config 소스 선언 집계"
    command_result=""

    if service_state=$(LC_ALL=C "$@" 2>/dev/null) && [[ -n "$service_state" ]]; then
        command_result="서비스 상태 조회:"$'\n'"$service_state"
    else
        command_result="서비스 상태 조회 불가"
    fi
    if [[ -f "$config" ]] &&
       count=$(awk '$1 ~ /^(server|pool|peer)$/ && NF >= 2 && $2 !~ /^#/ { n++ }
           END { print n+0 }' "$config" 2>/dev/null); then
        command_result+=$'\n'"$config 직접 소스 선언 ${count}개 (실행 설정 대조 필요)"
    else
        command_result+=$'\n'"$config 조회 불가"
    fi
    if sources=$(LC_ALL=C ntpq -pn 127.0.0.1 2>/dev/null); then
        count=$(awk '/^\*[^[:space:]]/ && $1 !~ /^\*127[.]127[.]/ && $4 != "l" { n++ }
            END { print n+0 }' <<< "$sources")
        command_result+=$'\n'"NTP 선택된 피어 ${count}개"
    else
        command_result+=$'\n'"NTP 피어 조회 불가"
    fi
}
