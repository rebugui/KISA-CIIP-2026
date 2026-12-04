#!/bin/bash

audit_unix_smf_logging_state() {
    local inventory state fmri extra recognized=0 active=0 disabled=0
    if inventory=$(LC_ALL=C svcs -H -o state,fmri svc:/system/system-log 2>/dev/null); then
        while read -r state fmri extra; do
            [[ -z "$extra" ]] || continue
            case "$fmri" in
                svc:/system/system-log:default|svc:/system/system-log:rsyslog) ;;
                *) continue ;;
            esac
            case "$state" in
                online|degraded) active=$((active + 1)) ;;
                disabled) disabled=$((disabled + 1)) ;;
                offline|maintenance|uninitialized|legacy_run) ;;
                *) continue ;;
            esac
            recognized=$((recognized + 1))
            command_result+="$fmri: $state"$'\n'
        done <<< "$inventory"
    fi
    if (( recognized == 0 )); then
        command_result+="로깅 SMF 상태 조회 불가"$'\n'
    else
        command_result+="활성 로깅 서비스 ${active}건, 비활성 로깅 서비스 ${disabled}건"$'\n'
    fi
}

audit_unix_src_logging_state() {
    local service result recognized=0
    for service in syslogd rsyslogd; do
        if result=$(LC_ALL=C lssrc -s "$service" 2>/dev/null | awk -v name="$service" '
            $1 == name && $NF == "active" { active=1 }
            $1 == name && $NF == "inoperative" { inactive=1 }
            END { if (active) print "active"; else if (inactive) print "inoperative" }
        ') && [[ -n "$result" ]]; then
            recognized=$((recognized + 1))
            command_result+="$service: $result"$'\n'
        fi
    done
    if (( recognized == 0 )); then
        command_result+="로깅 SRC 상태 조회 불가"$'\n'
    fi
}

audit_unix_logging_processes() {
    local processes
    if processes=$(LC_ALL=C ps -e -o comm 2>/dev/null | awk '
        NR > 1 {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            if (name ~ /^(syslogd|rsyslogd|syslog-ng)$/) count++
        }
        END { if (!seen) exit 1; print count+0 }
    '); then
        command_result+="표준 로깅 프로세스 ${processes}개"$'\n'
    else
        command_result+="로깅 프로세스 조회 불가"$'\n'
    fi
}

audit_unix_logging_evidence() {
    local platform="$1" config="$2" logs="$3" adm="$4" file lines recorded=0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="수집한 서비스 상태와 로그 메타데이터를 기관의 로깅 정책 및 실제 기록과 대조하세요."
    command_result=""
    case "$platform" in
        Solaris)
            command_executed="svcs -H -o state,fmri svc:/system/system-log 및 표준 로그 파일 조회"
            audit_unix_smf_logging_state
            ;;
        AIX)
            command_executed="lssrc 및 ps로 로깅 상태를 조회하고 설정과 로그 파일 메타데이터 확인"
            audit_unix_src_logging_state
            audit_unix_logging_processes
            ;;
        HP-UX)
            command_executed="ps로 로깅 프로세스를 조회하고 설정과 로그 파일 메타데이터 확인"
            audit_unix_logging_processes
            ;;
    esac

    for file in "$config/syslog.conf" "$config/rsyslog.conf" "$config"/rsyslog.d/*.conf \
                "$config/syslog-ng/syslog-ng.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] &&
           lines=$(awk '!/^[[:space:]]*([#;]|$)/ { n++ } END { print n+0 }' "$file" 2>/dev/null); then
            command_result+="$file: 주석 제외 설정 줄 ${lines}개"$'\n'
        else
            command_result+="$file: 조회 불가"$'\n'
        fi
    done
    for file in "$adm/messages" "$adm/syslog/syslog.log" "$adm/syslog/mail.log" "$logs/syslog" \
                "$logs/syslog.log" "$logs/messages" "$logs/auth.log" "$logs/secure" \
                "$logs/kern.log" "$logs/mail.log" "$logs/cron.log"; do
        if [[ -f "$file" && -s "$file" ]]; then
            recorded=$((recorded + 1))
            command_result+="$file: 비어 있지 않음"$'\n'
        fi
    done
    command_result+="비어 있지 않은 표준 로그 파일 ${recorded}개"
}
