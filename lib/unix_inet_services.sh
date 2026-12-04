#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

audit_unix_inet_services() {
    local platform="$1" profile="$2" config="$3" xinetd_directory="${4-}"
    local names="rlogin|rsh|rexec|login|shell|exec"
    local smf_names="rsh|rlogin|rexec|shell|exec" description="r 계열 서비스"
    local daemon_names="" socket_protocol="" socket_ports=""
    local xinetd_services=(echo chargen daytime discard time)
    if [[ "$profile" == legacy ]]; then
        names="echo|chargen|daytime|discard|time"
        smf_names="$names"
        description="점검 대상 inet 서비스"
    elif [[ "$profile" == finger ]]; then
        names="finger"
        smf_names="$names"
        description="Finger 서비스"
        daemon_names='(in[.])?fingerd'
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
    elif result=$(awk -v names="$names" -v profile="$profile" '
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
            case "$(uname -s 2>/dev/null):$(uname -r 2>/dev/null)" in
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
            for service in "${xinetd_services[@]}"; do
                local file="$xinetd_directory/$service"
                [[ -e "$file" || -L "$file" ]] || continue
                if result=$(awk -F= '
                    { sub(/#.*/, "") }
                    tolower($1) ~ /^[[:space:]]*disable[[:space:]]*$/ {
                        gsub(/[[:space:]]/, "", $2)
                        print tolower($2)
                    }
                ' "$file" 2>/dev/null); then
                    case "$result" in
                        yes) ;;
                        no) enabled=$((enabled + 1)) ;;
                        *) unknown=$((unknown + 1)) ;;
                    esac
                else
                    unknown=$((unknown + 1))
                fi
            done
        fi
    fi

    if [[ -n "$daemon_names" ]]; then
        command_executed+=" 및 ps -e -o comm= 실행 파일 조회"
        if result=$(LC_ALL=C ps -e -o comm= 2>/dev/null | awk -v names="$daemon_names" '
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
        if result=$(count_unix_service_ports "$socket_protocol" "$socket_ports"); then
            ports="$result"
            port_evidence="${ports}건"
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
    elif (( enabled > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="${description}가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다."
    elif (( ports > 0 )); then
        inspection_summary="대상 ${socket_protocol} 포트가 열려 있습니다. 해당 포트를 사용하는 서비스의 실제 종류를 확인하세요."
    elif (( unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 서비스 설정과 상태에 활성화된 ${description}가 없습니다."
    fi
}
