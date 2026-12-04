#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

read_unix_bind_packages() {
    case "$1" in
        AIX)
            LC_ALL=C lslpp -Lc 2>/dev/null | awk -F: '
                $2 ~ /^(bind[.]rte|bos[.]net[.]tcp[.]bind)$/ &&
                ($4 ~ /^(C|A|COMMITTED|APPLIED)$/ || $5 ~ /^(C|A|COMMITTED|APPLIED)$/) {
                    print $2 "=" $3
                }
            '
            ;;
        HP-UX)
            LC_ALL=C swlist -l product 2>/dev/null | awk '
                tolower($1) ~ /^bind(v?[0-9][[:alnum:]._-]*)?$/ { print $1 "=" $2 }
            '
            ;;
        Solaris)
            LC_ALL=C pkg list -H 2>/dev/null | awk '
                $1 ~ /^(service\/)?network\/dns\/bind$/ && $3 ~ /^i/ { print $1 "=" $2 }
            '
            ;;
    esac
}

audit_unix_dns_patch() {
    local platform="$1" packages record version result named_command="" candidate
    local package_count=0
    local version_pattern='^[[:alnum:]][[:alnum:].,+:~_-]*$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 DNS 서버와 공급사 보안 권고, 패치 이력 및 재기동 기록을 대조하세요."
    command_executed="named 버전 및 프로세스, 공급사 BIND 패키지와 서비스 상태 조회"
    command_result=""

    if packages=$(read_unix_bind_packages "$platform"); then
        while IFS= read -r record; do
            [[ "$record" == *=* ]] || continue
            version="${record#*=}"
            [[ "$version" =~ $version_pattern ]] || continue
            package_count=$((package_count + 1))
            command_result+="${record}"$'\n'
        done <<< "$packages"
        command_result+="확인한 공급사 BIND 패키지 ${package_count}건"$'\n'
    else
        command_result+="공급사 BIND 패키지 조회 불가"$'\n'
    fi

    if ! named_command=$(command -v named); then
        for candidate in /usr/sbin/named /usr/local/sbin/named /opt/freeware/sbin/named; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                named_command="$candidate"
                break
            fi
        done
    fi
    if [[ -n "$named_command" ]] &&
       result=$(LC_ALL=C "$named_command" -v 2>/dev/null | awk '$1 == "BIND" { print $2 }') &&
       [[ "$result" =~ ^[0-9][0-9A-Za-z.+:~_-]*$ ]]; then
        command_result+="named=${result}"$'\n'
    else
        command_result+="named 바이너리 버전 조회 불가"$'\n'
    fi

    if result=$(count_unix_daemons 'named|named[0-9]+'); then
        command_result+="실행 중인 named ${result}개"$'\n'
    else
        command_result+="named 실행 목록 조회 불가"$'\n'
    fi

    case "$platform" in
        AIX)
            if result=$(LC_ALL=C lssrc -s named 2>/dev/null | awk '
                $1 == "named" && $NF ~ /^(active|inoperative)$/ { print $NF }
            ') && [[ "$result" == active || "$result" == inoperative ]]; then
                command_result+="named SRC ${result}"$'\n'
            else
                command_result+="named SRC 조회 불가"$'\n'
            fi
            ;;
        Solaris)
            if result=$(LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/network\/dns\/server(:|$)/ && $1 ~ /^(online|degraded)$/ { active++ }
                END { if (!seen) exit 1; print active+0 }
            '); then
                command_result+="DNS 서버 SMF 활성 상태 ${result}건"$'\n'
            else
                command_result+="DNS 서버 SMF 조회 불가"$'\n'
            fi
            ;;
    esac
    command_result="${command_result%$'\n'}"
}
