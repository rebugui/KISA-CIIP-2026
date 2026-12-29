#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-38
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : DoS 공격에 취약한 서비스 비활성화
# @Description : echo, chargen, daytime 등 비활성화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_linux_inet_services() {
    local names="$1" port_pattern="$2" daemon_pattern="$3"
    shift 3
    local services=("$@")
    diagnosis_result="GOOD"
    status="양호"
    inspection_summary="확인한 기본 설정과 서비스 상태에서 대상 서비스가 활성화되어 있지 않습니다."
    local service file config listeners
    local enabled=0 unresolved=0
    local inetd_enabled=0 inetd_numeric=0 xinetd_scope=0

    if [[ -e /etc/inetd.conf || -L /etc/inetd.conf ]]; then
        if [[ -f /etc/inetd.conf ]] && config="$(command_exec awk -v names="$names" -v ports="$port_pattern" -v daemons="$daemon_pattern" '
            /^[[:space:]]*#/ { next }
            {
                service = $1
                sub(/^.+:/, "", service)
                if (service ~ ("^(" names ")(/(tcp|udp)6?)?$")) n++
                else if (NF >= 6 && $3 ~ /^(tcp|udp)(4|6|46)?(,|$)/ &&
                         service ~ /^[0-9]+$/ && (service + 0) ~ ("^(" ports ")$")) numeric++
                else if (daemons != "" && NF >= 6 && $3 ~ /^(tcp|udp)(4|6|46)?(,|$)/) {
                    program = $6
                    sub(/^.*\//, "", program)
                    if (program == "tcpd" && NF >= 7) { program = $7; sub(/^.*\//, "", program) }
                    if (program ~ daemons) n++
                }
            }
            END { print n+0, numeric+0 }
        ' /etc/inetd.conf 2>/dev/null)"; then
            read -r inetd_enabled inetd_numeric <<< "$config"
            enabled=$((enabled + inetd_enabled))
            unresolved=$((unresolved + inetd_numeric))
        else
            unresolved=$((unresolved + 1))
        fi
    fi
    if [[ -e /etc/xinetd.conf || -L /etc/xinetd.conf ]]; then
        if [[ ! -f /etc/xinetd.conf ]] || ! xinetd_scope="$(command_exec awk -v names="$names" -v standard="/etc/xinetd.d" '
            { sub(/#.*/, "") }
            $1 == "include" { n++ }
            $1 == "includedir" {
                sub(/\/+$/, "", $2)
                if ($2 != standard) n++
            }
            $1 == "service" {
                sub(/\{$/, "", $2)
                if ($2 ~ ("^(" names ")$")) n++
            }
            END { print n+0 }
        ' /etc/xinetd.conf 2>/dev/null)"; then
            xinetd_scope=1
        fi
        unresolved=$((unresolved + xinetd_scope))
    fi
    local xinetd_disabled=" " xinetd_no=0 xinetd_running=0 tcp_only=0
    if [[ -f /etc/xinetd.conf ]]; then
        xinetd_disabled=" $(command_exec awk '
            { sub(/#.*/, "") }
            $1 == "defaults" { defaults=1 }
            defaults && $1 == "disabled" && ($2 == "=" || $2 == "+=") { for (i=3; i<=NF; i++) printf "%s ", $i }
            /}/ { defaults=0 }
        ' /etc/xinetd.conf 2>/dev/null) " || xinetd_disabled=" "
    fi
    # r 계열은 TCP 서비스이며 UDP 512~514는 다른 서비스이다.
    [[ "$port_pattern" != '512|513|514' ]] || tcp_only=1
    local directory_unresolved=0
    if [[ ! -x /etc ]] || { [[ -e /etc/xinetd.d || -L /etc/xinetd.d ]] &&
        [[ ! -d /etc/xinetd.d || ! -x /etc/xinetd.d ]]; }; then
        directory_unresolved=1
        unresolved=$((unresolved + 1))
    fi
    # 파일 이름이 아니라 /etc/xinetd.d의 모든 파일에서 service 구역 이름을 읽는다.
    local state_line state_name
    if (( ! directory_unresolved )); then
        for file in /etc/xinetd.d/*; do
            [[ -e "$file" || -L "$file" ]] || continue
            case "${file##*/}" in *.*|*~) continue ;; esac
            if [[ -f "$file" ]] && config="$(command_exec awk -v names="$names" -v base="${file##*/}" -v services="${services[*]}" '
                BEGIN { n=split(services, list, " "); for (i=1; i<=n; i++) listed[list[i]]=1 }
                function wanted(name) { return name ~ ("^(" names ")$") || (name in listed) }
                function close_block() {
                    if (current != "" && wanted(current)) print current, (state == "" ? "?" : state)
                    current=""; state=""
                }
                { sub(/#.*/, "") }
                $1 == "service" { close_block(); current=tolower($2); sub(/[{]$/, "", current); blocks++; next }
                $1 ~ /^}/ { close_block(); next }
                tolower($0) ~ /^[[:space:]]*disable[[:space:]]*=/ {
                    value=$0
                    sub(/^[^=]*=/, "", value)
                    gsub(/[[:space:]]/, "", value)
                    state=(state == "" || state == tolower(value)) ? tolower(value) : "?"
                    if (!blocks) loose=state
                }
                END {
                    close_block()
                    if (!blocks && wanted(base)) print base, (loose == "" ? "?" : loose)
                }
            ' "$file" 2>/dev/null)"; then
                while read -r state_name state_line; do
                    case "$state_line" in
                        ""|yes) ;;
                        no)
                            if [[ "$xinetd_disabled" == *" $state_name "* ]]; then
                                :
                            elif [[ "$names" == telnet ]]; then
                                xinetd_no=$((xinetd_no + 1))
                            else
                                enabled=$((enabled + 1))
                            fi
                            ;;
                        *) unresolved=$((unresolved + 1)) ;;
                    esac
                done <<< "$config"
            else
                unresolved=$((unresolved + 1))
            fi
        done
    fi
    for service in "${services[@]}"; do
        local state_rc=0
        command_exec systemctl is-active --quiet "$service.service" "$service.socket" 2>/dev/null || state_rc=$?
        case "$state_rc" in
            0) enabled=$((enabled + 1)) ;;
            3|4|127) ;;
            *) if [[ -z "$daemon_pattern" || ! -r /proc/1/comm || "$(</proc/1/comm)" == systemd ]]; then unresolved=$((unresolved + 1)); fi ;;
        esac
    done

    local process_file process_name
    if [[ -n "$daemon_pattern" && -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" =~ $daemon_pattern ]]; then
                enabled=$((enabled + 1))
            fi
        done
    fi

    if (( xinetd_no > 0 )) && [[ -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" == xinetd ]]; then
                xinetd_running=1
            fi
        done
    fi

    local ports=0 port_error=""
    if listeners="$(command_exec ss -H -tuln 2>/dev/null)"; then
        if ! ports="$(awk -v ports="$port_pattern" -v tcp_only="$tcp_only" '!(tcp_only && $1 ~ /^udp/) && $5 ~ (":(" ports ")$") { n++ } END { print n+0 }' <<< "$listeners")" || [[ ! "$ports" =~ ^[0-9]+$ ]]; then
            ports=0
            port_error="확인 불가 (ss 출력 집계 실패)"
            unresolved=$((unresolved + 1))
        fi
    elif [[ -r /proc/net/tcp && -r /proc/net/udp ]]; then
        local -a tables=(/proc/net/tcp /proc/net/udp)
        for file in /proc/net/tcp6 /proc/net/udp6; do
            [[ ! -r "$file" ]] || tables+=("$file")
        done
        if ! ports="$(command_exec awk -v ports="$port_pattern" -v tcp_only="$tcp_only" '
            function hex_to_dec(value,    i, digit, sum) {
                value=toupper(value)
                for (i=1; i<=length(value); i++) {
                    digit=index("0123456789ABCDEF", substr(value,i,1))-1
                    if (digit < 0) return -1
                    sum=sum*16+digit
                }
                return sum
            }
            tcp_only && FILENAME ~ /udp6?$/ { next }
            FNR > 1 && ($4 == "0A" || (FILENAME ~ /udp6?$/ && $3 ~ /^0+:0000$/)) {
                split($2, address, ":")
                if (hex_to_dec(address[2]) ~ ("^(" ports ")$")) n++
            }
            END { print n+0 }
        ' "${tables[@]}" 2>/dev/null)"; then
            ports=0
            port_error="확인 불가 (ss 및 /proc/net 조회 실패)"
            unresolved=$((unresolved + 1))
        fi
    else
        port_error="확인 불가 (ss 실패, /proc/net 접근 불가)"
        unresolved=$((unresolved + 1))
    fi
    # 중지된 xinetd의 telnet 설정은 서비스를 제공하지 않는다. 확인할 수 없으면 수동진단.
    if (( xinetd_no > 0 )); then
        if (( xinetd_running )); then
            enabled=$((enabled + xinetd_no))
        elif (( EUID != 0 || ports > 0 )) || [[ ! -r /proc/self/comm ]]; then
            unresolved=$((unresolved + xinetd_no))
        fi
    fi
    command_result="- 대상 서비스: ${services[*]}"$'\n'"- 활성 근거: ${enabled}건"$'\n'"- 확인이 필요한 설정: ${unresolved}건"
    command_result+=$'\n'"- 기본 포트(${port_pattern//|/, }) 수신: ${port_error:-${ports}건}"
    if (( directory_unresolved )); then
        command_result+=$'\n'"- /etc/xinetd.d: 확인 불가 (경로 접근 실패, 디렉터리 검색 권한과 설정 파일 확인 필요)"
    fi
    if (( inetd_numeric > 0 )); then
        command_result+=$'\n'"- /etc/inetd.conf 숫자 포트: ${inetd_numeric}건 (연결된 서비스 확인 필요)"
    fi
    if (( xinetd_scope > 0 )); then
        command_result+=$'\n'"- xinetd 추가 설정 범위: 확인 필요 (/etc/xinetd.conf의 include 또는 대상 서비스 설정)"
    fi
    if (( enabled > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="대상 서비스가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다."
    elif (( unresolved > 0 || ports > 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="대상 서비스의 실제 설정 또는 기본 포트를 사용 중인 서비스를 확인하세요."
    fi

}



ITEM_ID="U-38"
ITEM_NAME="DoS 공격에 취약한 서비스 비활성화"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="많은 취약점을 가진 echo, discard, daytime, chargen, ntp, snmp 등의 서비스를 중지하여 시스템의 보안성을 높이기 위함"
GUIDELINE_THREAT="해당 서비스가 활성화된 경우, 시스템 정보 유출 및 DoS 공격의 대상이 될 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DoS 공격에 취약한 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="DoS 공격에 취약한 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="echo, discard, daytime, chargen, ntp, dns,snmp 등의 서비스 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result=""
    audit_linux_inet_services 'echo|chargen|daytime|discard|time' '7|9|13|19|37' '' echo chargen daytime discard time

    # 가이드는 SNMP·DNS·NTP도 DoS에 취약한 서비스로 든다.
    local dos_running="" ntp_running="" proc_file proc_name
    local snmp_rc=0 named_rc=0 bind_rc=0 proc_unknown=false
    command_exec systemctl is-active --quiet snmpd.service 2>/dev/null || snmp_rc=$?
    if (( snmp_rc == 0 )); then dos_running+="SNMP "; fi
    command_exec systemctl is-active --quiet named.service 2>/dev/null || named_rc=$?
    if (( named_rc != 0 )); then
        command_exec systemctl is-active --quiet bind9.service 2>/dev/null || bind_rc=$?
    fi
    if (( named_rc == 0 || bind_rc == 0 )); then dos_running+="DNS "; fi

    # 조회 범위와 종료코드는 현황에만 반영한다.
    if [[ ! -r /proc/1/comm || ! -r /proc || ! -x /proc ]]; then
        proc_unknown=true
    elif (( EUID != 0 )) && ! command_exec awk '
        $2 == "/proc" { seen=1; if ($4 ~ /(^|,)hidepid=([124]|noaccess|invisible|ptraceable)(,|$)/) hidden=1 }
        END { exit (!seen || hidden) }
    ' /proc/mounts 2>/dev/null; then
        proc_unknown=true
    fi
    command_processes
    for proc_file in /proc/[0-9]*/comm; do
        if ! { read -r proc_name <"$proc_file"; } 2>/dev/null; then
            [[ ! -d "${proc_file%/comm}" ]] || proc_unknown=true
            continue
        fi
        case "$proc_name" in
            snmpd) [[ "$dos_running" == *SNMP* ]] || dos_running+="SNMP " ;;
            named) [[ "$dos_running" == *DNS* ]] || dos_running+="DNS " ;;
            ntpd|chronyd|systemd-timesyn*) ntp_running="$proc_name" ;;
        esac
    done
    local snmp=없음 dns=없음 ntp=없음 rc
    if [[ "$proc_unknown" == true ]]; then
        snmp="확인 불가"
        dns="확인 불가"
        ntp="확인 불가"
    fi
    # 비활성(3), 유닛 없음(4), systemctl 없음(127)은 프로세스 조회 결과를 따른다.
    case "$snmp_rc" in
        0|3|4|127) ;;
        *) snmp="확인 불가" ;;
    esac
    for rc in "$named_rc" "$bind_rc"; do
        case "$rc" in
            0|3|4|127) ;;
            *) dns="확인 불가" ;;
        esac
    done
    [[ "$dos_running" != *SNMP* ]] || snmp="실행 중"
    [[ "$dos_running" != *DNS* ]] || dns="실행 중"
    command_result+=$'\n'"- SNMP 서비스: $snmp"$'\n'"- DNS 서비스: $dns"
    command_result+=$'\n'"- 실행 중인 NTP 데몬: ${ntp_running:-$ntp}"
    if [[ -n "$dos_running" ]]; then
        if [[ "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="${dos_running% } 서비스가 실행 중입니다. 업무상 필요한 서비스인지 확인하세요."
        fi
    fi
    [[ -z "$ntp_running" ]] || inspection_summary+=" (NTP 데몬 ${ntp_running} 실행 중: 시각 동기화 필요 여부는 별도 확인)"

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
