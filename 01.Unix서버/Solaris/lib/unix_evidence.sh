#!/bin/bash
# AIX, HP-UX 및 Solaris의 파일·서비스 설정 증적 수집 함수

# results.sh가 없으면 기록하지 않는다.
declare -F command_ran >/dev/null || command_ran() { :; }

# 존재하지 않는 것으로 보이는 경로가 상위 디렉터리 접근 거부 때문인지 구분한다.
unix_path_blocked() {
    local path="$1"
    while [[ ! -e "$path" && "$path" == /?*/* ]]; do path="${path%/*}"; done
    [[ -d "$path" && ! -x "$path" ]]
}

unix_access_ls_flags() {
    if [[ "$(uname -s)" == AIX ]]; then
        printf '%s\n' -eldnL
    else
        printf '%s\n' -ldnL
    fi
}

unix_file_has_standard_access() {
    local file="$1" ls_flags="$2" listing permissions
    listing="$(command_ran "ls $ls_flags $file"; LC_ALL=C ls "$ls_flags" "$file" 2>/dev/null)" || return 1
    read -r permissions _ <<< "$listing"
    [[ "$permissions" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][.-]?$ ]]
}

read_unix_file_metadata() {
    local file="$1" metadata mask uid links rest index flags=0
    [[ -f "$file" ]] && metadata=$(command_ran "ls -ldnL $file"; LC_ALL=C ls -ldnL "$file" 2>/dev/null) || return 1
    read -r mask links uid rest <<< "$metadata"
    [[ "$mask" =~ ^-[r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-] && "$uid" =~ ^[0-9]+$ ]] || return 1
    for ((index=1; index<=9; index++)); do
        case "${mask:index:1}" in
            r|w|x|s|t) flags=$((flags | (1 << (9 - index)))) ;;
        esac
    done
    [[ "${mask:3:1}" == [sS] ]] && flags=$((flags | 04000))
    [[ "${mask:6:1}" == [sS] ]] && flags=$((flags | 02000))
    [[ "${mask:9:1}" == [tT] ]] && flags=$((flags | 01000))
    printf '%04o:%s\n' "$flags" "$uid"
}

audit_unix_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}" metadata mode uid
    local owner_allowed=false
    diagnosis_result="MANUAL"
    status="수동진단"
    command_executed="ls로 파일 UID·권한 및 확장 권한 표시 조회"
    command_ran "파일 존재 확인: $file"
    if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
        inspection_summary="파일 소유자와 권한을 확인할 수 없습니다."
        command_result="$file: 메타데이터 조회 불가"
        return
    fi

    mode="${BASH_REMATCH[1]}" uid="${BASH_REMATCH[2]}"
    command_result="$file: 권한 $mode, UID $uid"
    if [[ "$uid" == 0 ]] ||
       { [[ "$allow_service_owners" == true ]] &&
         [[ "$uid" == "$(command_ran "id -u bin"; id -u bin 2>/dev/null)" || "$uid" == "$(command_ran "id -u sys"; id -u sys 2>/dev/null)" ]]; }; then
        owner_allowed=true
    fi
    if [[ "$owner_allowed" == false && "$allow_service_owners" == true ]] && (( (8#$mode & ~8#$allowed) == 0 )) &&
       { ! id -u bin >/dev/null 2>&1 || ! id -u sys >/dev/null 2>&1; }; then
        inspection_summary="bin·sys 계정의 UID를 조회할 수 없어 소유자를 확인하지 못했습니다."
        command_result+=" / bin·sys UID 조회 실패"
    elif [[ "$owner_allowed" == false ]] || (( (8#$mode & ~8#$allowed) != 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="파일 소유자 또는 권한이 기준을 충족하지 않습니다."
    elif unix_file_has_standard_access "$file" "$(unix_access_ls_flags)"; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="파일 소유자와 권한이 기준을 충족합니다."
    else
        inspection_summary="파일의 확장 권한 또는 메타데이터 조회 상태를 확인하세요."
        command_result+=" / 확장 권한 또는 조회 상태 추가 확인 필요"
    fi
}

audit_unix_config_files() {
    local allowed="$1" allow_service_owners="$2"
    shift 2
    local file evidence="" checked=0 violations=0 unknown=0
    command_ran "파일 존재 확인: $*"
    for file in "$@"; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_unix_root_file "$file" "$allowed" "$allow_service_owners"
        case "$diagnosis_result" in
            GOOD) checked=$((checked + 1)) ;;
            VULNERABLE) violations=$((violations + 1)) ;;
            *) unknown=$((unknown + 1)) ;;
        esac
        evidence+="$command_result"$'\n'
    done

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="서비스 사용 여부와 실제 설정 경로의 소유자 및 권한을 확인하세요."
    command_executed="ls로 서비스 설정의 UID·권한 및 확장 권한 표시 조회"
    command_result="${evidence%$'\n'}"
    if [[ -z "$evidence" ]]; then
        command_result="점검 경로 $*에서 확인된 설정 파일 0개"
    fi
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="소유자 또는 권한 기준을 충족하지 않는 설정 파일이 있습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 설정 파일이 소유자와 권한 기준을 충족합니다."
    fi
}

record_unix_filter_output() {
    local label="$1" lines
    shift
    command_ran "$*"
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

audit_unix_inet_services() {
    local platform="$1" profile="$2" config="$3" xinetd_directory="${4-}"
    local names="rlogin|rsh|rexec|login|shell|exec"
    local smf_names="rsh|rlogin|rexec|shell|exec" description="r 계열 서비스"
    local daemon_names="" socket_protocol="" socket_ports=""
    local xinetd_services=(echo chargen daytime discard time)
    [[ "$profile" != r-command ]] || xinetd_services=(rlogin rsh rexec login shell exec rsync)
    if [[ "$profile" == legacy ]]; then
        names="echo|chargen|daytime|discard|time"
        smf_names="$names"
        description="점검 대상 inet 서비스"
    elif [[ "$profile" == finger ]]; then
        names="finger"
        smf_names="$names"
        description="Finger 서비스"
        daemon_names='(in[.])?fingerd'
        socket_protocol="TCP"
        socket_ports="79"
    elif [[ "$profile" == tftp-talk ]]; then
        names="tftp|talk|ntalk"
        smf_names="(tftp|talk|ntalk)(/(udp|tcp)6?)?"
        description="tftp·talk·ntalk 서비스"
        daemon_names='(in[.])?(tftpd|talkd|ntalkd)'
        xinetd_services=(tftp talk ntalk)
        socket_protocol="UDP"
        socket_ports="69|517|518"
    elif [[ "$profile" == telnet ]]; then
        names="telnet"
        smf_names="telnet(/tcp6?)?"
        description="Telnet 서비스"
        daemon_names='(in[.])?(telnetd|telnetd[.]ssl|inetutils-telnetd)'
        xinetd_services=(telnet)
        socket_protocol="TCP"
        socket_ports="23"
    elif [[ "$profile" == ftp ]]; then
        names="ftp"
        smf_names="(ftp|vsftpd|proftpd|pure-ftpd|wu-ftpd)(/tcp6?)?"
        description="FTP 서비스"
        daemon_names='(in[.])?(ftpd|vsftpd|proftpd|pure-ftpd|wu-ftpd)'
        xinetd_services=(ftp vsftpd proftpd pure-ftpd wu-ftpd)
        socket_protocol="TCP"
        socket_ports="21|990"
    fi
    local enabled=0 unknown=0 result service
    local metadata_pattern='^([0-9]+):([0-9]+)$'
    command_executed="inetd 설정 조회"

    if [[ "$platform" == Solaris ]] && command -v inetadm >/dev/null 2>&1; then
        command_executed="inetadm으로 SMF 서비스 활성화 설정 조회"
        command_ran "inetadm"
        if result=$(LC_ALL=C inetadm 2>/dev/null | awk -v names="$smf_names" -v profile="$profile" '
            $1 == "ENABLED" && $2 == "STATE" && $3 == "FMRI" { header=1; next }
            NF == 0 { next }
            $3 !~ /^svc:\// { unknown++; next }
            $3 ~ ("^svc:/network/(" names ")(:|$)") ||
            (profile == "r-command" && $3 == "svc:/network/login:rlogin") {
                if ($1 == "enabled") enabled++
                else if ($1 != "disabled") unknown++
            }
            END { if (!header) unknown++; printf "%d:%d", enabled, unknown }
        ') && [[ "$result" =~ $metadata_pattern ]]; then
            enabled="${BASH_REMATCH[1]}"
            unknown="${BASH_REMATCH[2]}"
        else
            unknown=$((unknown + 1))
        fi
    elif result=$(command_ran "awk (${description} 행) $config"; awk -v names="$names" -v profile="$profile" '
        (profile == "finger" || profile == "tftp-talk" || profile == "telnet" || profile == "ftp") { sub(/[[:space:]]+#.*/, "") }
        tolower($1) ~ ("^(" names ")(/(tcp|udp)6?)?$") {
            if (NF < 6 || ((profile == "telnet" || profile == "ftp") && ($2 != "stream" || $3 !~ /^tcp[46]?$/))) unknown++
            else enabled++
        }
        END { printf "%d:%d", enabled, unknown }
    ' "$config" 2>/dev/null) && [[ "$result" =~ $metadata_pattern ]]; then
        enabled="${BASH_REMATCH[1]}"
        unknown="${BASH_REMATCH[2]}"
        if [[ "$platform" == Solaris ]]; then
            case "$(command_ran "uname -s; uname -r"; uname -s 2>/dev/null):$(uname -r 2>/dev/null)" in
                SunOS:5.[0-9]) ;;
                *) unknown=$((unknown + 1)) ;;
            esac
        fi
    else
        unknown=$((unknown + 1))
    fi

    local src_services=()
    if [[ "$platform" == AIX ]]; then
        case "$profile" in
            r-command) src_services=(login shell exec) ;;
            finger) src_services=(finger) ;;
            tftp-talk) src_services=(tftp talk ntalk) ;;
            telnet) src_services=(telnet) ;;
            ftp) src_services=(ftp) ;;
        esac
    fi
    if [[ -n "${src_services[0]-}" ]]; then
        command_executed+=" 및 lssrc -t 서비스 상태 조회"
        for service in "${src_services[@]}"; do
            command_ran "lssrc -t $service"
            if result=$(LC_ALL=C lssrc -t "$service" 2>/dev/null | awk -v name="$service" '
                $1 == name && $NF == "active" { active=1 }
                $1 == name && $NF == "inoperative" { inactive=1 }
                END { if (active) print "active"; else if (inactive) print "inactive" }
            '); then
                case "$result" in
                    active) enabled=$((enabled + 1)) ;;
                    inactive) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
        done
    fi

    if [[ -n "$xinetd_directory" && ( -e "$xinetd_directory" || -L "$xinetd_directory" ) ]]; then
        command_executed+=" 및 xinetd 설정 조회"
        if [[ ! -d "$xinetd_directory" || ! -r "$xinetd_directory" || ! -x "$xinetd_directory" ]]; then
            unknown=$((unknown + 1))
        else
            # Telnet: xinetd 프로세스가 없음을 확인하면 남은 설정은 활성 근거로 세지 않는다.
            local xinetd_stopped=false processes=""
            if [[ "$profile" == telnet ]] &&
               processes=$(command_ran "ps -e -o comm="; LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null) && [[ -n "$processes" ]] &&
               ! grep '\(^\|/\)xinetd[[:space:]]*$' <<< "$processes" >/dev/null 2>&1; then
                xinetd_stopped=true
            fi
            local file names_list="${xinetd_services[*]}"
            command_ran "awk (service·disable 행) $xinetd_directory/*"
            for file in "$xinetd_directory"/*; do
                [[ "$xinetd_stopped" == false ]] || break
                [[ -e "$file" || -L "$file" ]] || continue
                # xinetd는 이름에 '.'이 있거나 '~'로 끝나는 파일을 읽지 않는다.
                case "${file##*/}" in *.*|*~) continue ;; esac
                if [[ -f "$file" ]] && result=$(awk -v names="$names_list" -v base="${file##*/}" '
                    BEGIN { n=split(names, list, " "); for (i=1; i<=n; i++) wanted[list[i]]=1 }
                    function close_block() {
                        if (current in wanted) print (state == "" ? "?" : state)
                        current=""; state=""
                    }
                    { sub(/#.*/, "") }
                    $1 == "service" { close_block(); current=tolower($2); blocks++; next }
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
                        # service 줄이 없는 조각 파일은 파일 이름이 서비스 이름일 때만 해석한다.
                        if (!blocks && (base in wanted)) print (loose == "" ? "?" : loose)
                    }
                ' "$file" 2>/dev/null); then
                    local state_line
                    while IFS= read -r state_line; do
                        case "$state_line" in
                            ""|yes) ;;
                            no) enabled=$((enabled + 1)) ;;
                            *) unknown=$((unknown + 1)) ;;
                        esac
                    done <<< "$result"
                else
                    unknown=$((unknown + 1))
                fi
            done
        fi
    fi

    if [[ -n "$daemon_names" ]]; then
        command_executed+=" 및 ps -e -o comm= 실행 파일 조회"
        command_ran "ps -e -o comm="
        if result=$(LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null | awk -v names="$daemon_names" '
            {
                sub(/^[[:space:]]+/, "")
                sub(/[[:space:]]+$/, "")
            }
            NF { seen++ }
            $0 ~ ("(^|/)(" names ")$") { active++ }
            END {
                if (!seen) exit 1
                print active + 0
            }
        '); then
            enabled=$((enabled + result))
        else
            unknown=$((unknown + 1))
        fi
    fi

    if [[ "$platform" == Solaris && "$profile" == ftp ]]; then
        command_executed+=" 및 svcs로 FTP 서비스 상태 조회"
        command_ran "svcs -a -H -o state,fmri"
        if result=$(LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk -v names="$smf_names" '
            $2 ~ /^svc:\// { seen++ }
            $2 ~ ("^svc:/network/(" names ")(:|$)") {
                if ($1 == "online" || $1 == "degraded") active++
                else if ($1 != "disabled") unknown++
            }
            END { if (!seen) exit 1; printf "%d:%d", active, unknown }
        ') && [[ "$result" =~ $metadata_pattern ]]; then
            enabled=$((enabled + BASH_REMATCH[1]))
            unknown=$((unknown + BASH_REMATCH[2]))
        else
            unknown=$((unknown + 1))
        fi
    fi

    local ports=0 port_evidence="조회 불가"
    if [[ -n "$socket_protocol" ]]; then
        command_executed+=" 및 netstat -an ${socket_protocol} 로컬 포트 조회"
        command_ran "netstat -an"
        if result=$(count_unix_service_ports "$socket_protocol" "$socket_ports"); then
            ports="$result"
            port_evidence="${ports}건"
        else
            unknown=$((unknown + 1))
        fi
    fi

    local review=0 review_note="" processes_list=""
    if [[ "$profile" == r-command ]]; then
        if [[ "$platform" == Solaris ]] && command -v inetadm >/dev/null 2>&1; then
            command_ran "inetadm"
            if result=$(LC_ALL=C inetadm 2>/dev/null | awk '
                $1 == "enabled" && $3 ~ /^svc:\/network\/rsync([\/:]|$)/ { count++ } END { print count+0 }
            '); then review="$result"; else unknown=$((unknown + 1)); fi
        elif [[ -f "$config" ]] && result=$(command_ran "awk (rsync 행) $config"; awk '
            { sub(/#.*/, "") } tolower($1) == "rsync" { count++ } END { print count+0 }
        ' "$config" 2>/dev/null); then
            review="$result"
        fi
        (( review == 0 )) || review_note="rsync 서비스가 활성 상태입니다. 업무상 필요 여부와 접근 통제를 확인하세요."
    elif [[ "$profile" == legacy ]]; then
        command_executed+=" 및 ps -e -o comm= 실행 파일 조회(SNMP·DNS·NTP)"
        if processes_list=$(command_ran "ps -e -o comm="; LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null) && [[ -n "$processes_list" ]]; then
            processes_list=$(awk '{ sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); sub(/^.*\//, ""); print }' <<< "$processes_list")
            review=$(awk '/^(snmpd|snmpdx|snmpdm|snmpdv3(e|ne)?|named)$/ { count++ } END { print count+0 }' <<< "$processes_list")
            (( review == 0 )) || review_note="SNMP·DNS 서비스가 실행 중입니다. 업무상 필요한 서비스인지 확인하세요."
            if grep -E '^(ntpd|xntpd|chronyd)$' <<< "$processes_list" >/dev/null 2>&1; then
                review_note+=" (NTP 데몬 실행 중: 시각 동기화 필요 여부는 별도 확인)"
            fi
        else
            unknown=$((unknown + 1))
        fi
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${description}의 활성화 설정 또는 상태를 확인할 수 없습니다."
    command_result="${description} 활성 근거 ${enabled}건, 확인 불가 ${unknown}건"
    if [[ -n "$socket_protocol" ]]; then
        command_result+=", 대상 ${socket_protocol} 로컬 포트 ${port_evidence}"
    fi
    if (( enabled > 0 )) && [[ "$profile" == ftp ]]; then
        inspection_summary="FTP 서비스의 실제 TLS 강제 정책을 확인하세요."
    elif (( enabled > 0 )) && [[ "$profile" == r-command ]]; then
        inspection_summary="r 계열 서비스가 활성 상태이거나 등록되어 있습니다. 업무상 필요한 서비스인지와 접근 통제를 확인하세요."
    elif (( enabled > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="${description}가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다."
    elif (( ports > 0 )); then
        inspection_summary="대상 ${socket_protocol} 포트가 열려 있습니다. 해당 포트를 사용하는 서비스의 실제 종류를 확인하세요."
    elif (( review > 0 )); then
        inspection_summary="$review_note"
    elif (( unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 서비스 설정과 상태에 활성화된 ${description}가 없습니다.${review_note}"
    fi
    [[ -z "$review_note" ]] || command_result+=$'\n'"$review_note"
}

count_unix_service_ports() {
    LC_ALL=C netstat -an 2>/dev/null | awk -v protocol="$1" -v numbers="$2" '
        $1 == "Proto" && $2 == "Recv-Q" { seen=1 }
        $1 == protocol ":" { seen=1; protocol_table=1; next }
        /^[[:space:]]*[[:alpha:]]+:/ { protocol_table=0 }
        function target(address) { return address ~ ("[.:](" numbers ")$") }
        $1 ~ ("^" tolower(protocol) "(4|6)?$") {
            seen=1
            if (target($4) && (protocol == "UDP" || $NF == "LISTEN")) ports++
            next
        }
        protocol_table && target($1) && (protocol == "UDP" || $NF == "LISTEN") { ports++ }
        END { if (!seen) exit 1; print ports+0 }
    '
}

count_unix_daemons() {
    command_ran "ps -e -o comm"
    LC_ALL=C UNIX95=1 ps -e -o comm 2>/dev/null | awk -v names="$1" '
        NR > 1 && NF {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            gsub(/^\[|\]$/, "", name)
            if (name ~ ("^(" names ")$")) count++
        }
        END { if (!seen) exit 1; print count+0 }
    '
}

read_unix_startup_switch() {
    command_ran "awk ($2= 행) $1"
    LC_ALL=C awk -v name="$2" '
        { sub(/#.*/, "") }
        $0 ~ ("^[[:space:]]*(export[[:space:]]+)?" name "=") {
            sub(/^[^=]*=/, "")
            sub(/[[:space:]]+$/, "")
            if ($0 == "0") disabled++
            else if ($0 == "1") enabled++
            else invalid++
        }
        END {
            if (invalid || (enabled && disabled)) print "unknown"
            else if (enabled) print "enabled"
            else if (disabled) print "disabled"
        }
    ' "$1" 2>/dev/null
}

read_sendmail_privacy_policy() {
    command_ran "awk (PrivacyOptions 행) $1"
    LC_ALL=C awk -v purpose="$2" '
        function inspect(    value, options, count, i, qrun, expn, vrfy, current) {
            if (!collect) return
            value = tolower(line)
            if (value ~ /[^a-z0-9,[:space:]]/) {
                uncertain++
                return
            }
            count = split(value, options, /[,[:space:]]+/)
            for (i=1; i<=count; i++) {
                if (options[i] == "restrictqrun") qrun=1
                if (options[i] == "noexpn" || options[i] == "goaway") expn=1
                if (options[i] == "novrfy" || options[i] == "goaway") vrfy=1
            }
            if (purpose == "queue") current = qrun ? "restricted" : "open"
            else current = sprintf("noexpn=%d, novrfy=%d", expn, vrfy)
            if (state != "" && state != current) uncertain++
            state = current
        }
        /^[[:space:]]/ && collect { line = line " " $0; next }
        {
            inspect()
            collect = 0
            if (substr($0, 1, 1) == "O" && tolower($0) ~ /^o[[:space:]]+privacyoptions[[:space:]]*=/) {
                line = $0
                sub(/^[^=]*=/, "", line)
                collect = 1
            } else if ($0 ~ /^Op/) {
                line = substr($0, 3)
                collect = 1
            } else if (tolower($0) ~ /^[[:space:]]*o[[:space:]]+privacyoptions([[:space:]]|=|$)/) {
                uncertain++
            }
        }
        END {
            inspect()
            if (uncertain) print "unknown"
            else if (state != "") print state
            else if (purpose == "queue") print "open"
            else print "noexpn=0, novrfy=0"
        }
    ' "$1" 2>/dev/null
}

read_unix_exim_acl() {
    local exim_command="$1" option="$2" result
    local query=("$exim_command" -bP "$option")
    local pattern="^${option}[[:space:]]*=[[:space:]]*([^[:space:]].*)?$"
    if command -v timeout >/dev/null 2>&1; then
        query=(timeout 5 "${query[@]}")
    elif command -v gtimeout >/dev/null 2>&1; then
        query=(gtimeout 5 "${query[@]}")
    fi
    if result=$(command_ran "${query[*]}"; LC_ALL=C "${query[@]}" 2>/dev/null) && [[ "$result" =~ $pattern ]]; then
        if [[ -n "${BASH_REMATCH[1]-}" ]]; then
            printf '%s\n' '설정됨'
        else
            printf '%s\n' '미설정'
        fi
    else
        printf '%s\n' '조회 불가'
    fi
}

audit_unix_bind_policy() {
    local mode="$1"
    local config="${CIIP_BIND_CONFIG:-}" candidate checker="" counts
    local unreadable_candidate=""
    local matches=0 broad blocked review keys primary_review forwarded forwarding_blocked forwarding_review
    local format='^([0-9]+[[:space:]]){2}[0-9]+$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 DNS 서버의 BIND 설정 경로와 영역별 전송 제한을 확인하세요."
    command_executed="named-checkconf -c -p -x로 영역별 allow-transfer 적용 정책 조회"
    command_result=""
    if [[ "$mode" == update ]]; then
        format='^([0-9]+[[:space:]]){7}[0-9]+$'
        inspection_summary="실제 DNS 서비스의 동적 업데이트 범위와 키·주 서버 승인 정책을 대조하세요."
        command_executed="named-checkconf -c -p -x로 영역별 업데이트 및 전달 정책 조회"
    fi

    local named_state="" named_args="" process_scope="" other_dns=""
    command_executed+="; ps -e -o args= (DNS 실행 파일 이름과 named 실행 인자 조회)"
    if named_args=$(command_ran "ps -e -o args="; LC_ALL=C UNIX95=1 ps -e -o args= 2>/dev/null) && [[ -n "$named_args" ]]; then
        process_scope=$(awk '
            { name=$1; sub(/^.*\//, "", name) }
            name ~ /^named-(checkconf|checkzone|compilezone|rrchecker|journalprint)$/ { next }
            name != "named" {
                if (name ~ /^(named[-_][[:alnum:]_.-]+|named[0-9]+|pdns_server(-[[:alnum:]_.-]+)?|knotd|nsd|unbound|dnsmasq)$/ && !seen[name]++)
                    other=other (other == "" ? "" : ", ") name
                next
            }
            {
                running++; path="default"
                for (i=2; i<=NF; i++) {
                    if ($i ~ /^-t/) path="unknown"
                    else if ($i == "-c") { if (path != "unknown") path=$(i+1); i++ }
                    else if ($i ~ /^-c./) { if (path != "unknown") path=substr($i, 3) }
                }
                if (path != "default" && path !~ /^\//) path="unknown"
                if (running > 1 && path != result) path="unknown"
                result=path
            }
            END { printf "%s\n%s", (running ? result : "stopped"), other }
        ' <<< "$named_args")
        named_state="${process_scope%%$'\n'*}"
        if [[ "$process_scope" == *$'\n'* ]]; then other_dns="${process_scope#*$'\n'}"; fi
        # 이름은 다른 DNS 제품 또는 미확인 named 변형의 조사 근거일 뿐 포트 활성 증명이 아니다.
        if [[ "$named_state" == stopped ]] && (( EUID != 0 )); then named_state=unseen; fi
    else
        named_state=unknown
    fi
    if [[ -n "$other_dns" && ( "$named_state" == stopped || "$named_state" == unseen ) ]]; then
        command_result="별도 DNS 설정 확인이 필요한 실행 파일: ${other_dns}. BIND 설정만으로 서비스 전체를 판정할 수 없습니다."
        return 0
    fi
    if [[ "$named_state" == unknown && -z "$config" ]]; then
        command_result="실행 중인 named의 설정 경로를 확정할 수 없습니다. CIIP_BIND_CONFIG로 실제 설정 경로를 지정하세요."
        return 0
    fi
    if [[ -z "$config" && "$named_state" == /* ]]; then config="$named_state"; fi
    if [[ -z "$config" ]]; then
        command_ran "파일 존재 확인: /etc/named.conf /etc/bind/named.conf"
        for candidate in /etc/named.conf /etc/bind/named.conf; do
            if unix_path_blocked "$candidate"; then
                unreadable_candidate="$candidate"
                continue
            fi
            [[ -e "$candidate" || -L "$candidate" ]] || continue
            matches=$((matches + 1))
            config="$candidate"
        done
        if (( matches != 1 )); then
            command_result="기본 BIND 설정 후보 ${matches}개. CIIP_BIND_CONFIG로 실제 설정 경로를 지정하세요."
            return 0
        fi
    elif [[ "$config" != /* ]]; then
        command_result="CIIP_BIND_CONFIG는 절대 경로로 지정해야 합니다."
        return 0
    fi
    if [[ ! -f "$config" || ! -r "$config" ]]; then
        command_result="지정된 BIND 설정 파일 조회 불가"
        return 0
    fi

    if ! checker=$(command -v named-checkconf); then
        for candidate in /usr/sbin/named-checkconf /usr/local/sbin/named-checkconf /opt/freeware/sbin/named-checkconf; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                checker="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$checker" ]]; then
        command_result="named-checkconf 조회 불가"
        return 0
    fi

    # Read canonical policy with plugin loading suppressed and shared keys masked.
    local query=("$checker" -c -p -x "$config")
    if command -v timeout >/dev/null 2>&1; then
        query=(timeout 10 "${query[@]}")
    elif command -v gtimeout >/dev/null 2>&1; then
        query=(gtimeout 10 "${query[@]}")
    fi
    command_ran "${query[*]}"
    if ! counts=$(set -o pipefail
        LC_ALL=C "${query[@]}" 2>/dev/null | LC_ALL=C awk -v mode="$mode" -f "${BASH_SOURCE[0]%/*}/bind_zone_policy.awk" 2>/dev/null
    ) || [[ ! "$counts" =~ $format ]]; then
        command_result="BIND 설정 파싱 또는 적용 정책 조회 불가"
        return 0
    fi

    if [[ "$mode" == update ]]; then
        read -r broad blocked keys primary_review forwarded forwarding_blocked forwarding_review review <<< "$counts"
        command_result="주 영역 전체 허용 ${broad}개, 전면 차단 ${blocked}개, 키 정책 ${keys}개, ACL 추가 확인 ${primary_review}개"
        command_result+=$'\n'"보조 영역 전달 허용 ${forwarded}개, 전달 차단 ${forwarding_blocked}개, 전달 ACL 추가 확인 ${forwarding_review}개, 기타 추가 확인 ${review}건"
        return 0
    fi

    read -r broad blocked review <<< "$counts"
    command_result="전체 허용 영역 ${broad}개, 전면 차단 영역 ${blocked}개, 추가 확인 ${review}건"
    command_result+=$'\n'"읽은 설정: ${config}"
    if [[ -n "$other_dns" ]]; then
        command_result+=$'\n'"별도 DNS 설정 확인이 필요한 실행 파일: ${other_dns}"
    fi
    if [[ "$named_state" == unknown || ( "$named_state" == unseen && -z "${CIIP_BIND_CONFIG:-}" ) ]]; then
        inspection_summary="named 실행 범위를 확인하지 못했습니다. 수집한 BIND 설정은 참고이며 다른 DNS 서비스와 실제 적용 범위를 확인하세요."
    elif [[ "$named_state" == stopped && -z "${CIIP_BIND_CONFIG:-}" ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="프로세스 목록에서 식별 대상 DNS 실행 파일이 확인되지 않습니다(남은 설정은 참고)."
    elif (( broad > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 설정에서 모든 클라이언트에 전송을 허용하는 영역이 있습니다."
    elif [[ -n "$other_dns" ]]; then
        inspection_summary="확인한 BIND 정책 외에 다른 DNS 제품 또는 named 변형의 실제 설정을 확인하세요."
    elif [[ -n "$unreadable_candidate" ]]; then
        inspection_summary="접근 거부로 확인하지 못한 BIND 설정 후보가 있습니다: ${unreadable_candidate}"
    elif (( blocked > 0 && review == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 전송 대상 영역의 적용 정책이 전면 차단입니다."
    else
        inspection_summary="영역별 전송 조건과 승인된 보조 서버를 대조하세요."
    fi
}

audit_unix_ftp_banner() {
    local platform="$1" etc="$2" catalog="${3-}" file result kind path
    local inline files usable standard disabled custom uncertain terse host version
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 FTP 서비스의 최초 접속 응답에서 제품명·버전·시스템 정보가 노출되는지 확인하세요."
    command_executed="FTP 기본 설정과 배너 참조 파일 메타데이터 조회"
    command_result=""

    command_ran "파일 존재 확인: $etc/vsftpd.conf $etc/vsftpd/vsftpd.conf $etc/proftpd.conf $etc/proftpd/proftpd.conf"
    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_ran "awk (ftpd_banner·banner_file 행) $file"; LC_ALL=C awk '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*ftpd_banner[[:space:]]*=[[:space:]]*[^[:space:]]/ { print "inline" }
            /^[[:space:]]*banner_file[[:space:]]*=[[:space:]]*[^[:space:]]/ {
                sub(/^[^=]*=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                print "file " $0
            }
        ' "$file" 2>/dev/null); then
            inline=0 files=0 usable=0
            while IFS=' ' read -r kind path; do
                case "$kind" in
                    inline) inline=$((inline + 1)) ;;
                    file)
                        files=$((files + 1))
                        if [[ "$path" == /* && -f "$path" && -r "$path" && -s "$path" ]]; then
                            usable=$((usable + 1))
                        fi
                        ;;
                esac
            done <<< "$result"
            command_result+="vsftpd 직접 배너 ${inline}건, 배너 파일 지정 ${files}건, 읽을 수 있는 파일 ${usable}건"$'\n'
        else
            command_result+="vsftpd 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_ran "awk (ServerIdent 행) $file"; LC_ALL=C awk '
            tolower($1) == "serverident" {
                mode=tolower($2)
                if (mode == "off") disabled++
                else if (mode == "on" && ($3 == "" || $3 ~ /^#/)) standard++
                else if (mode == "on") custom++
                else unknown++
            }
            END { print standard+0, disabled+0, custom+0, unknown+0 }
        ' "$file" 2>/dev/null); then
            read -r standard disabled custom uncertain <<< "$result"
            command_result+="ProFTPD ServerIdent 기본 On ${standard}건, Off ${disabled}건, 사용자 지정 On ${custom}건, 추가 확인 ${uncertain}건"$'\n'
        else
            command_result+="ProFTPD 설정 조회 불가"$'\n'
        fi
    done

    case "$platform" in
        AIX)
            file="$etc/ftpaccess.ctl"
            if [[ -f "$file" ]] && result=$(command_ran "awk (herald 행) $file"; LC_ALL=C awk '
                tolower($0) ~ /^[[:space:]]*herald[[:space:]]*:/ { count++ }
                END { print count+0 }
            ' "$file" 2>/dev/null); then
                command_result+="AIX herald 선언 ${result}건"$'\n'
            fi
            if [[ -f "$catalog" ]] && result=$(command_ran "dspcat -g $catalog"; LC_ALL=C dspcat -g "$catalog" 2>/dev/null | awk '
                index($0, "FTP server (%s) ready.") { count++ }
                END { print count+0 }
            '); then
                command_result+="AIX FTP 카탈로그 기본 템플릿 ${result}건"$'\n'
            else
                command_result+="AIX FTP 카탈로그 조회 불가"$'\n'
            fi
            ;;
        HP-UX|Solaris)
            for file in "$etc/ftpd/ftpaccess" "$etc/ftpaccess"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && result=$(command_ran "awk (greeting·banner 행) $file"; LC_ALL=C awk '
                    tolower($1) == "greeting" && tolower($2) == "terse" { terse++ }
                    tolower($1) == "suppresshostname" && tolower($2) == "yes" { host++ }
                    tolower($1) == "suppressversion" && tolower($2) == "yes" { version++ }
                    tolower($1) == "banner" && $2 !~ /^(#|$)/ { banner++ }
                    END { print terse+0, host+0, version+0, banner+0 }
                ' "$file" 2>/dev/null); then
                    read -r terse host version files <<< "$result"
                    command_result+="FTP greeting terse ${terse}건, 호스트명 숨김 ${host}건, 버전 숨김 ${version}건, 배너 파일 지정 ${files}건"$'\n'
                else
                    command_result+="ftpaccess 설정 조회 불가"$'\n'
                fi
            done
            if [[ "$platform" == Solaris && -f "$etc/default/ftpd" ]] &&
               result=$(command_ran "awk (BANNER 행) $etc/default/ftpd"; LC_ALL=C awk '
                   /^[[:space:]]*BANNER[[:space:]]*=/ { count++ }
                   END { print count+0 }
               ' "$etc/default/ftpd" 2>/dev/null); then
                command_result+="Solaris BANNER 선언 ${result}건"$'\n'
            fi
            ;;
    esac

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 FTP 배너 설정을 확인하지 못했습니다.}"
}

read_unix_vsftpd_userlist() {
    command_ran "awk (userlist_* 행) $1"
    LC_ALL=C awk -v default_file="$2" '
        /^[[:space:]]*userlist_(enable|deny|file)[[:space:]]*=/ {
            key=$0
            sub(/=.*/, "", key)
            gsub(/[[:space:]]/, "", key)
            value=$0
            sub(/^[^=]*=[[:space:]]*/, "", value)
            sub(/[[:space:]]+$/, "", value)
            if ((key in settings && settings[key] != value) ||
                (key != "userlist_file" && value !~ /^(YES|NO)$/)) invalid[key]=1
            settings[key]=value
        }
        END {
            if (invalid["userlist_enable"]) print "unknown -"
            else if (settings["userlist_enable"] != "YES") print "disabled -"
            else if (invalid["userlist_deny"] || invalid["userlist_file"]) print "unknown -"
            else {
                mode=(settings["userlist_deny"] == "NO" ? "allow" : "deny")
                file=("userlist_file" in settings ? settings["userlist_file"] : default_file)
                print "enabled", mode, file
            }
        }
    ' "$1" 2>/dev/null
}

query_snmp_access_counts() {
    command_ran "awk (SNMP 접근 설정 행) ${1:-/etc/snmp/snmpd.conf}"
    LC_ALL=C awk -v scope="${2:-versions}" '
        /^[[:space:]]*#/ { next }
        {
            directive=tolower($1)
            if (scope == "acl") {
                if (directive == "view") views++
                if (directive == "access" || directive == "authaccess") access++
                if (directive == "agentaddress") {
                    for (i=2; i<=NF && $i !~ /^#/; i++) {
                        count=split(tolower($i), endpoints, ",")
                        for (j=1; j<=count; j++) {
                            if (endpoints[j] == "") continue
                            endpoint=endpoints[j]
                            sub(/^(udp|tcp)6?:/, "", endpoint)
                            if (endpoint ~ /^(127[.][0-9.]+|localhost|\[::1\])(:[0-9]+)?$/) loopback++
                            else if (endpoint ~ /^([0-9]+|[*](:[0-9]+)?|0[.]0[.]0[.]0(:[0-9]+)?|\[::\](:[0-9]+)?|:[0-9]+)$/) wildcard++
                            else other++
                        }
                    }
                }
            }
            if (directive ~ /^include(file|dir|search)?$/) { includes++; next }
            if (directive ~ /^(ro|rw)user$/ || (directive == "group" && tolower($3) == "usm")) v3++
            if (directive ~ /^(ro|rw)community6?$/) {
                legacy++
                source_field=3
                source=($3 ~ /^#/ ? "" : $3)
            } else if (directive ~ /^com2sec6?$/) {
                legacy++
                source_field=($2 == "-Cn" ? 5 : 3)
                source=$source_field
                if (scope == "acl" && (NF <= source_field || $(source_field+1) ~ /^#/)) { unknown++; next }
            } else next
            if (scope == "acl") {
                ambiguous=(NF < 2 || $2 ~ /^#/ || source ~ /^-/)
                for (k=2; k<=source_field; k++) if ($k ~ /["\\]/) ambiguous=1
                if (ambiguous) { unknown++; next }
            }
            if (source == "" || tolower(source) == "default" || source ~ /^(0[.]0[.]0[.]0\/(0|0[.]0[.]0[.]0)|::\/0)$/) broad++
            else explicit++
        }
        END {
            printf "%d:%d:%d:%d", legacy, v3, broad, includes
            if (scope == "acl")
                printf ":%d:%d:%d:%d:%d:%d:%d", explicit, unknown, views, access, loopback, wildcard, other
        }
    ' "${1:-/etc/snmp/snmpd.conf}" 2>/dev/null
}

# 점검 대상 서비스의 상태: running(실행·온디맨드 등록), stopped, unknown.
read_unix_service_state() {
    local platform="$1" kind="$2" etc="$3"
    local daemons names fmri result processes="" file
    local running=0 unknown=0 smf=false inetd=0 active xinetd
    case "$kind" in
        nfs)
            daemons='nfsd|rpc[.]nfsd|mountd|rpc[.]mountd|ganesha[.]nfsd|unfsd'
            names='nfsd|mountd|rpc[.]mountd'
            fmri='network/nfs/server'
            ;;
        ftp)
            daemons='(in[.])?(ftpd|vsftpd|proftpd|pure-ftpd|wu-ftpd)'
            names='ftp'
            fmri='network/(ftp|vsftpd|proftpd|pure-ftpd|wu-ftpd)'
            ;;
        snmp)
            daemons='snmpd|snmptrapd|snmpdx|snmpdm|snmpdv1|snmpdv3(e|ne)?|snmpd64|aixmibd'
            names='snmp|snmpd'
            fmri='(application/management|network)/(sma|net-snmp|snmp|snmpd|snmpdx|snmptrapd)'
            ;;
        smtp)
            # master는 Postfix, smtpd는 Postfix·OpenSMTPD 프로세스다.
            daemons='sendmail|sendmail-mta|master|exim([0-9.-]*)|smtpd|qmail-send|qmail-smtpd'
            names='smtp|smtps|submission'
            fmri='network/(smtp|sendmail|postfix|exim|opensmtpd|qmail)'
            ;;
    esac
    service_query="ps -e -o comm=, inetd 설정"

    if processes=$(command_ran "ps -e -o comm="; LC_ALL=C UNIX95=1 ps -e -o comm= 2>/dev/null) &&
       result=$(awk -v daemons="$daemons" '
           {
               sub(/^[[:space:]]+/, "")
               sub(/[[:space:]].*$/, "")
               sub(/:$/, "")
               sub(/^.*\//, "")
           }
           NF { seen++ }
           $0 ~ ("^(" daemons ")$") { active++ }
           $0 == "xinetd" { xinetd++ }
           $0 == "inetd" { inetd++ }
           END { if (!seen) exit 1; printf "%d %d %d", active, xinetd, inetd }
       ' <<< "$processes"); then
        read -r active xinetd inetd <<< "$result"
        running=$((running + active))
        # xinetd가 실행 중이면 그 설정 범위를 여기서 확정하지 않는다.
        if (( xinetd > 0 )); then
            unknown=$((unknown + 1))
        fi
    else
        unknown=$((unknown + 1))
    fi

    case "$platform" in
        AIX)
            service_query+=", lssrc -a"
            if result=$(command_ran "lssrc -a"; LC_ALL=C lssrc -a 2>/dev/null | awk -v daemons="$daemons" '
                $1 == "Subsystem" && $NF == "Status" { seen=1 }
                $1 ~ ("^(" daemons ")$") {
                    if ($NF == "active") active++
                    else if ($NF != "inoperative") unknown++
                }
                END { if (!seen) exit 1; printf "%d %d", active, unknown }
            '); then
                running=$((running + ${result% *}))
                unknown=$((unknown + ${result#* }))
            else
                unknown=$((unknown + 1))
            fi
            ;;
        Solaris)
            if command -v svcs >/dev/null 2>&1; then
                service_query+=", svcs -a"
                if result=$(command_ran "svcs -a -H -o state,fmri"; LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk -v fmri="$fmri" '
                    $2 ~ /^svc:\// { seen++ }
                    $2 ~ ("^svc:/(" fmri ")(/(tcp|udp)6?)?(:|$)") {
                        if ($1 == "online" || $1 == "degraded") active++
                        else if ($1 != "disabled") unknown++
                    }
                    END { if (!seen) exit 1; printf "%d %d", active, unknown }
                '); then
                    smf=true
                    running=$((running + ${result% *}))
                    unknown=$((unknown + ${result#* }))
                else
                    unknown=$((unknown + 1))
                fi
            else
                case "$(command_ran "uname -s; uname -r"; uname -s 2>/dev/null):$(uname -r 2>/dev/null)" in
                    SunOS:5.[0-9]) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            fi
            ;;
        HP-UX) ;;
        *) unknown=$((unknown + 1)) ;;
    esac

    # inetd가 실행 중일 때만 그 설정 행이 서비스를 제공한다. SMF 환경의 inetd는 inetd.conf를 쓰지 않는다.
    file="$etc/inetd.conf"
    if (( inetd == 0 )) || [[ "$smf" == true ]]; then
        :
    elif [[ -f "$file" ]] && result=$(command_ran "awk (서비스 행) $file"; LC_ALL=C awk -v names="$names" -v daemons="$daemons" '
        { sub(/#.*/, "") }
        NF == 0 { next }
        {
            found=($1 ~ ("^(" names ")(/(tcp|udp)6?)?$"))
            for (i=2; i<=NF; i++) {
                program=$i
                sub(/^.*\//, "", program)
                if (program ~ ("^(" daemons ")$")) found=1
            }
            if (found) count++
        }
        END { print count+0 }
    ' "$file" 2>/dev/null); then
        running=$((running + result))
    else
        unknown=$((unknown + 1))
    fi

    service_state=unknown
    if (( running > 0 )); then
        service_state=running
    elif (( unknown == 0 )); then
        service_state=stopped
    fi
    service_evidence="서비스 상태(${kind}): ${service_state}, 실행·온디맨드 근거 ${running}건, 조회 불가 ${unknown}건"
}

# 중지가 확인되면 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
apply_unix_service_state() {
    local label="$1"
    command_result+=$'\n'"${service_evidence}"
    command_executed+=" 및 ${service_query}"
    if [[ "$service_state" == stopped ]]; then
        diagnosis_result="N/A"
        status="N/A"
        inspection_summary="${label} 서비스가 실행 중이 아니고 동작하는 온디맨드 기동 설정도 없어 해당 없음입니다(중지된 inetd·xinetd에 남은 설정은 참고)."
    elif [[ "$service_state" != running ]]; then
        command_result+=$'\n'"설정 점검 결과(참고): ${status} - ${inspection_summary}"
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="${label} 서비스의 실행 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요."
    fi
}

# 마운트 목록에서 네트워크 파일시스템과 지정 경로 아래의 로컬 마운트를 읽는다. 조회 실패는 1.
unix_read_mounts() {
    local platform="$1" under="${2-}" listing="" rows=""
    UNIX_NETWORK_MOUNTS=()
    UNIX_NETWORK_TYPES=()
    UNIX_SUBMOUNTS=()
    if [[ "$platform" == AIX ]]; then
        listing=$(command_ran "mount"; LC_ALL=C mount 2>/dev/null) || return 1
    else
        [[ -r /etc/mnttab ]] || return 1
        listing=$(command_ran "cat /etc/mnttab"; cat /etc/mnttab 2>/dev/null) || return 1
    fi
    # 출력: N|S <유형> <마운트 경로>
    rows=$(awk -v platform="$platform" -v under="$under" '
        function network(type) { return type ~ /^(nfs[234]?|cifs|smbfs|smbc|smb3|ncpfs|afs|glusterfs|ceph|lustre|gpfs|9p|davfs|stnfs|cachefs|cachefs3|nfsdyn)$/ }
        {
            if (platform == "AIX") {
                if ($1 ~ /^\//) { path=$2; type=$3 }
                else if (network($3)) { path=$2; type=$3 }
                else { path=$3; type=$4 }
            } else { path=$2; type=$3 }
            if (path !~ /^\//) next
            seen++
            if (network(type)) print "N " type " " path
            else if (under != "" && index(path, under "/") == 1 && type !~ /^(fd|proc|autofs|devfs|objfs|ctfs|mntfs)$/) print "S " type " " path
        }
        END { if (!seen) exit 1 }
    ' <<< "$listing") || return 1
    local kind fstype path
    while read -r kind fstype path; do
        case "$kind" in
            N) UNIX_NETWORK_MOUNTS+=("$path"); UNIX_NETWORK_TYPES+=("$fstype") ;;
            S) UNIX_SUBMOUNTS+=("$path") ;;
        esac
    done <<< "$rows"
}

# 네트워크 마운트가 있거나 목록을 읽지 못하면 양호를 수동진단으로 낮춘다.
unix_network_mount_gate() {
    local note=""
    if ! unix_read_mounts "$1"; then
        note="마운트 목록을 조회하지 못해 검색 범위를 확정할 수 없습니다."
    elif (( ${#UNIX_NETWORK_MOUNTS[@]} )); then
        note="네트워크 마운트는 검색하지 않았습니다: ${UNIX_NETWORK_MOUNTS[*]}"
    fi
    [[ -n "$note" ]] || return 0
    command_result+=$'\n'"$note"
    if [[ "$diagnosis_result" == GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="$note"
    fi
}
