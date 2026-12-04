#!/bin/bash
# Collect U-66 service, configuration and log metadata without log contents.

audit_linux_logging_evidence() {
    status="수동진단"
    inspection_summary="수집 증거를 조직의 로그 기록 정책과 대조해 대상 이벤트와 저장 위치를 확인하세요."
    command_executed="서비스·프로세스 상태, 표준 설정과 로그 메타데이터, journalctl 조회"
    command_result=""
    local unit file process count modified journal
    local active=0 processes=0
    diagnosis_result="MANUAL"

    for unit in rsyslog syslog-ng sysklogd systemd-journald; do
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$unit.service" 2>/dev/null; then
            active=$((active + 1))
        fi
    done
    for file in /proc/[0-9]*/comm; do
        if { IFS= read -r process < "$file"; } 2>/dev/null; then
            case "$process" in
                rsyslogd|syslog-ng|syslogd|systemd-journal) processes=$((processes + 1)) ;;
            esac
        fi
    done
    command_result="활성 로깅 유닛 ${active}개, 표준 로깅 프로세스 ${processes}개"

    for file in /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf /etc/syslog.conf \
        /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf; do
        [[ -f "$file" ]] || continue
        if count=$(awk '!/^[[:space:]]*([#;]|$)/ { n++ } END { print n+0 }' "$file" 2>/dev/null); then
            command_result+=$'\n'"${file} 주석 제외 설정 줄 ${count}개"
        else
            command_result+=$'\n'"${file} 조회 불가"
        fi
    done

    count=0
    for file in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure /var/log/kern.log; do
        if [[ -f "$file" && -s "$file" ]] && modified=$(stat -Lc '%y' -- "$file" 2>/dev/null); then
            count=$((count + 1))
            command_result+=$'\n'"${file} 기록 존재, 마지막 변경 ${modified}"
        fi
    done
    command_result+=$'\n'"비어 있지 않은 표준 로그 파일 ${count}개"

    if command -v journalctl >/dev/null 2>&1; then
        if journal=$(LC_ALL=C timeout 10 journalctl --quiet --no-pager -n 1 -o json \
            --output-fields=__REALTIME_TIMESTAMP 2>/dev/null); then
            if [[ "$journal" == *'"__REALTIME_TIMESTAMP"'* ]]; then
                command_result+=$'\n'"조회 가능한 저널 기록 있음"
            else
                command_result+=$'\n'"조회 범위에 저널 기록 없음"
            fi
        else
            command_result+=$'\n'"저널 조회 불가"
        fi
    fi
}
