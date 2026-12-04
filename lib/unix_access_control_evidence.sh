#!/bin/bash

record_unix_filter_output() {
    local label="$1" lines
    shift
    if lines=$(LC_ALL=C "$@" 2>/dev/null | awk '/[^[:space:]]/ { n++ } END { print n+0 }'); then
        command_result+="$label: 출력 ${lines}줄"$'\n'
    else
        command_result+="$label: 조회 불가"$'\n'
    fi
}

record_unix_native_filter_evidence() {
    local platform="$1"
    case "$platform" in
        AIX)
            record_unix_filter_output "IP Security IPv4 활성 목록" lsfilt -v 4 -a
            record_unix_filter_output "IP Security IPv6 활성 목록" lsfilt -v 6 -a
            ;;
        HP-UX)
            record_unix_filter_output "IPFilter 인바운드 목록" ipfstat -i
            ;;
        Solaris)
            record_unix_filter_output "PF 기본 규칙 목록" pfctl -sr
            record_unix_filter_output "IPFilter 인바운드 목록" ipfstat -i
            ;;
    esac
}

audit_unix_access_control_evidence() {
    local platform="$1" file rules
    shift
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="수집한 방화벽 및 TCP Wrappers 증적을 실제 수신 서비스와 기관의 허용 IP·포트 정책에 대조하세요."
    command_executed="TCP Wrappers 설정과 제품별 활성 필터 출력 줄 수 집계"
    command_result=""

    for file in "$@"; do
        if [[ -f "$file" ]] &&
           rules=$(awk '{ sub(/#.*/, "") } /[^[:space:]]/ { n++ } END { print n+0 }' "$file" 2>/dev/null); then
            command_result+="$file: 주석 제외 ${rules}줄"$'\n'
        elif [[ -e "$file" || -L "$file" ]]; then
            command_result+="$file: 조회 불가"$'\n'
        else
            command_result+="$file: 파일 없음"$'\n'
        fi
    done

    record_unix_native_filter_evidence "$platform"
    command_result="${command_result%$'\n'}"
}
