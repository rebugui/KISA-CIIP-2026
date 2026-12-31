#!/bin/bash
source "${BASH_SOURCE[0]%/*}/linux_service_state.sh" || return 1
# Linux의 inetd, xinetd, systemd 및 실행 상태를 함께 점검한다.
audit_linux_inet_services() {
    local names="$1" port_pattern="$2" daemon_pattern="$3"
    shift 3
    local services=("$@")
    diagnosis_result="GOOD"
    status="양호"
    inspection_summary="확인한 기본 설정과 서비스 상태에서 대상 서비스가 활성화되어 있지 않습니다."
    local service file config listeners
    local enabled=0 unresolved=0
    local inetd_enabled=0 inetd_numeric=0 xinetd_scope=0 xinetd_enabled=0
    local inetd_details="" xinetd_details="" active_details="" pending_details="" display

    command_read_files /etc/inetd.conf /etc/xinetd.conf
    if [[ -e /etc/inetd.conf || -L /etc/inetd.conf ]]; then
        if [[ -f /etc/inetd.conf ]] && config="$(command_exec awk -v names="$names" -v ports="$port_pattern" -v daemons="$daemon_pattern" '
            /^[[:space:]]*#/ { next }
            {
                service = $1
                sub(/^.+:/, "", service)
                if (service ~ ("^(" names ")(/(tcp|udp)6?)?$")) print "active", NR, service
                else if (NF >= 6 && $3 ~ /^(tcp|udp)(4|6|46)?(,|$)/ &&
                         service ~ /^[0-9]+$/ && (service + 0) ~ ("^(" ports ")$")) print "numeric", NR, service
                else if (daemons != "" && NF >= 6 && $3 ~ /^(tcp|udp)(4|6|46)?(,|$)/) {
                    program = $6
                    sub(/^.*\//, "", program)
                    if (program == "tcpd" && NF >= 7) { program = $7; sub(/^.*\//, "", program) }
                    if (program ~ daemons) print "active", NR, program
                }
            }
        ' /etc/inetd.conf 2>/dev/null)"; then
            local kind lineno found
            while read -r kind lineno found; do
                [[ -n "$kind" ]] || continue
                ciip_display_name display "$found"
                if [[ "$kind" == active ]]; then
                    inetd_enabled=$((inetd_enabled + 1))
                    inetd_details+=$'\n'"  - /etc/inetd.conf:${lineno} ($display)"
                else
                    inetd_numeric=$((inetd_numeric + 1))
                    pending_details+=$'\n'"  - /etc/inetd.conf:${lineno} (숫자 포트 $display)"
                fi
            done <<< "$config"
            enabled=$((enabled + inetd_enabled))
            unresolved=$((unresolved + inetd_numeric))
        else
            unresolved=$((unresolved + 1))
            pending_details+=$'\n  - /etc/inetd.conf (조회 실패)'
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
        if (( xinetd_scope )); then
            pending_details+=$'\n'"  - /etc/xinetd.conf (추가 확인 ${xinetd_scope}건)"
        fi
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
        pending_details+=$'\n  - /etc/xinetd.d (검색 불가)'
        unresolved=$((unresolved + 1))
    fi
    # 파일 이름이 아니라 /etc/xinetd.d의 모든 파일에서 service 구역 이름을 읽는다.
    local state_line state_name
    if (( ! directory_unresolved )); then
        for file in /etc/xinetd.d/*; do
            [[ -e "$file" || -L "$file" ]] || continue
            case "${file##*/}" in *.*|*~) continue ;; esac
            command_read_files "$file"
            ciip_display_name display "$file"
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
                                xinetd_details+=$'\n'"  - $display ($state_name, disable=no)"
                            else
                                enabled=$((enabled + 1))
                                xinetd_enabled=$((xinetd_enabled + 1))
                                xinetd_details+=$'\n'"  - $display ($state_name, disable=no)"
                            fi
                            ;;
                        *) unresolved=$((unresolved + 1))
                           pending_details+=$'\n'"  - $display ($state_name, disable 확인 필요)" ;;
                    esac
                done <<< "$config"
            else
                unresolved=$((unresolved + 1))
                pending_details+=$'\n'"  - $display (조회 실패)"
            fi
        done
    fi
    for service in "${services[@]}"; do
        local state_rc=0
        command_exec systemctl is-active --quiet "$service.service" "$service.socket" 2>/dev/null || state_rc=$?
        case "$state_rc" in
            0) enabled=$((enabled + 1))
               active_details+=$'\n'"  - $service.service 또는 $service.socket (활성)" ;;
            3|4|127) ;;
            *) if [[ -n "$daemon_pattern" && -r /proc/1/comm ]]; then command_read /proc/1/comm; fi
               if [[ -z "$daemon_pattern" || ! -r /proc/1/comm || "$(</proc/1/comm)" == systemd ]]; then
                   unresolved=$((unresolved + 1))
                   pending_details+=$'\n'"  - $service.service 또는 $service.socket (조회 실패)"
               fi ;;
        esac
    done

    local process_file process_name
    if [[ -n "$daemon_pattern" && -r /proc/self/comm ]]; then
        command_processes
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" =~ $daemon_pattern ]]; then
                enabled=$((enabled + 1))
                active_details+=$'\n'"  - $process_name ($process_file)"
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
    local remaining="" inetd_state inetd_evidence="" retained=0
    if (( xinetd_no > 0 )); then
        if (( xinetd_running )); then
            enabled=$((enabled + xinetd_no))
            xinetd_enabled=$xinetd_no
        elif (( EUID != 0 || ports > 0 )) || [[ ! -r /proc/self/comm ]]; then
            unresolved=$((unresolved + xinetd_no))
            pending_details+="$xinetd_details"
        else
            retained=$xinetd_no
            remaining=$xinetd_details
        fi
        (( xinetd_running )) || xinetd_details=""
    fi
    # U-34·38·44·52에서 다른 활성 근거가 없는 경우에만 잔여 설정을 구분한다.
    local -a targets=()
    case "${ITEM_ID:-}" in
        U-34) targets=(finger fingerd in.fingerd) ;;
        U-38) targets=("${services[@]}") ;;
        U-44) targets=("${services[@]}" tftpd talkd ntalkd in.tftpd in.talkd in.ntalkd) ;;
        U-52) targets=("${services[@]}" in.telnetd) ;;
    esac
    if (( ${#targets[@]} && enabled > 0 && enabled == inetd_enabled + xinetd_enabled &&
          unresolved == 0 && ports == 0 && EUID == 0 )); then
        read_linux_inetd_state
        local standalone=""
        if [[ "$ITEM_ID" == U-38 && "$inetd_state" == absent ]]; then
            # echo와 time 자체는 일반 명령이다. 실행형 데몬 단서가 있으면 기존 판정을 유지한다.
            for process_file in /proc/[0-9]*/comm; do
                { read -r process_name <"$process_file"; } 2>/dev/null || continue
                case "$process_name" in echo|time) continue ;; esac
                if [[ "$process_name" =~ ^(in[.])?($names)d?$ ]]; then
                    standalone+=$'\n'"  - $process_name ($process_file)"
                fi
            done
            [[ -z "$standalone" ]] || inetd_evidence+=$'\n'"- 별도 실행 프로세스 확인 필요$standalone"
        fi
        if [[ "$inetd_state" == absent && -z "$standalone" ]] && linux_units_absent "${targets[@]}"; then
            retained=$((retained + enabled))
            remaining+="$inetd_details$xinetd_details"
            enabled=0
            inetd_details="" xinetd_details=""
            inspection_summary="표준 경로에 inetd·xinetd 실행 파일이 없고 대상 서비스가 비활성 상태입니다. 남은 설정은 현황에서 확인하세요."
        fi
    fi
    command_result="- 대상 서비스: ${services[*]}"$'\n'"- 활성 근거: ${enabled}건$inetd_details$xinetd_details$active_details"
    command_result+=$'\n'"- 확인이 필요한 설정: ${unresolved}건$pending_details"
    command_result+=$'\n'"- 기본 포트(${port_pattern//|/, }) 수신: ${port_error:-${ports}건}"
    [[ -z "$inetd_evidence" ]] || command_result+=$'\n'"$inetd_evidence"
    (( retained == 0 )) || command_result+=$'\n'"- 남은 설정: ${retained}건$remaining"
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
