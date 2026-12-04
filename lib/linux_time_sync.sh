#!/bin/bash
# Collect local time synchronization evidence for U-65.

audit_linux_time_sync() {
    status="수동진단"
    inspection_summary="실행 중인 시간 동기화 방식과 기준에 맞는 승인된 시간 소스를 확인하세요."
    command_executed="chronyc -n sources, ntpq -pn 127.0.0.1, timedatectl 및 표준 설정 조회"
    command_result=""
    local sources selected file count daemon process
    local running_count=0

    diagnosis_result="MANUAL"
    for file in /proc/[0-9]*/comm; do
        if { IFS= read -r process < "$file"; } 2>/dev/null; then
            case "$process" in
                chronyd|ntpd|ntpsec|systemd-timesyn) running_count=$((running_count + 1)) ;;
            esac
        fi
    done
    command_result="표준 시간 동기화 데몬 프로세스 ${running_count}개"

    for file in /etc/ntp.conf /etc/ntpsec/ntp.conf /etc/chrony/chrony.conf /etc/chrony.conf; do
        [[ -f "$file" ]] || continue
        if count=$(awk '$1 ~ /^(server|pool|peer)$/ && $2 !~ /^#/ && NF >= 2 { n++ }
            END { print n+0 }' "$file" 2>/dev/null); then
            command_result+=$'\n'"${file} 직접 소스 선언 ${count}개 (실행 중인 데몬에 적용됐는지 확인 필요)"
        else
            command_result+=$'\n'"${file} 조회 불가"
        fi
    done

    if command -v chronyc >/dev/null 2>&1; then
        if sources=$(LC_ALL=C timeout 5 chronyc -n sources 2>/dev/null); then
            selected=$(awk '$1 ~ /^[=^]\*$/ { n++ } END { print n+0 }' <<< "$sources")
            command_result+=$'\n'"Chrony 선택된 네트워크 소스 ${selected}개"
        else
            command_result+=$'\n'"Chrony 소스 조회 불가"
        fi
    fi

    if command -v ntpq >/dev/null 2>&1; then
        if sources=$(LC_ALL=C timeout 5 ntpq -pn 127.0.0.1 2>/dev/null); then
            selected=$(awk '/^\*[^[:space:]]/ && $1 !~ /^\*127[.]127[.]/ { n++ }
                END { print n+0 }' <<< "$sources")
            command_result+=$'\n'"NTP 선택된 피어 ${selected}개"
        else
            command_result+=$'\n'"NTP 피어 조회 불가"
        fi
    fi

    if command -v timedatectl >/dev/null 2>&1; then
        if daemon=$(timeout 5 timedatectl show --property=NTPSynchronized --value 2>/dev/null); then
            case "$daemon" in
                yes) command_result+=$'\n'"시스템 인터페이스 동기화 보고 yes" ;;
                no) command_result+=$'\n'"시스템 인터페이스 동기화 보고 no" ;;
                *) command_result+=$'\n'"시스템 인터페이스 동기화 상태 확인 필요" ;;
            esac
        else
            command_result+=$'\n'"시스템 인터페이스 동기화 상태 조회 불가"
        fi
    fi
}
