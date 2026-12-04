#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

read_unix_mail_packages() {
    case "$1" in
        AIX)
            LC_ALL=C lslpp -Lc bos.net.tcp.sendmail 2>/dev/null | awk -F: '
                $2 == "bos.net.tcp.sendmail" && ($4 ~ /^(C|A|COMMITTED|APPLIED)$/ ||
                    $5 ~ /^(C|A|COMMITTED|APPLIED)$/) { print $2 "=" $3 }
            '
            ;;
        HP-UX)
            LC_ALL=C swlist -l product 2>/dev/null | awk '
                tolower($1) ~ /^(sendmail|postfix|exim)(-[[:alnum:]_.-]+)?$/ { print $1 "=" $2 }
            '
            ;;
        Solaris)
            LC_ALL=C pkg list -H service/network/smtp/sendmail 2>/dev/null | awk '
                $1 == "service/network/smtp/sendmail" && $3 ~ /^i/ { print $1 "=" $2 }
            '
            ;;
    esac
}

audit_unix_mail_versions() {
    local platform="$1" packages record name version result service
    local approved="${CIIP_UNIX_APPROVED_MTA_VERSIONS:-}" approval=""
    local installed=0 compared=0 unmatched=0
    local version_pattern='^[[:alnum:]][[:alnum:].,+:~_-]*$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 메일 서버의 패키지와 패치 수준을 벤더 권고 및 기관 승인 목록과 대조하세요."
    command_executed="플랫폼 패키지 목록, 메일 바이너리 버전 및 서비스 상태 조회"
    command_result=""

    if ! { [[ -n "$approved" && -f "$approved" && -r "$approved" ]] &&
       approval=$(LC_ALL=C awk '
           /^[[:space:]]*$/ { next }
           /^(AIX|HP-UX|Solaris):[A-Za-z0-9.\/_-]+=[A-Za-z0-9][A-Za-z0-9.,+:~_-]*$/ { valid++; print; next }
           { invalid++ }
           END { exit (invalid || !valid) }
       ' "$approved"); }; then
        approval=""
    fi

    if packages=$(read_unix_mail_packages "$platform"); then
        while IFS= read -r record; do
            [[ "$record" == *=* ]] || continue
            name="${record%%=*}"
            version="${record#*=}"
            [[ "$version" =~ $version_pattern ]] || continue
            installed=$((installed + 1))
            command_result+="${name}=${version}"$'\n'
            if [[ -n "$approval" ]] && result=$(LC_ALL=C awk -F= -v key="$platform:$name" -v version="$version" '
                $1 == key { found=1; if ($2 == version) match_found=1 }
                END {
                    if (!found) exit 1
                    print match_found ? "match" : "mismatch"
                }
            ' <<< "$approval"); then
                compared=$((compared + 1))
                [[ "$result" == match ]] || unmatched=$((unmatched + 1))
            fi
        done <<< "$packages"
    else
        command_result+="공급사 패키지 조회 불가"$'\n'
    fi

    if result=$(LC_ALL=C postconf -h mail_version 2>/dev/null) && [[ "$result" =~ $version_pattern ]]; then
        command_result+="Postfix=${result}"$'\n'
    fi
    if result=$(LC_ALL=C exim -bV 2>/dev/null | awk '$1 == "Exim" && $2 == "version" { print $3 }') &&
       [[ "$result" =~ $version_pattern ]]; then
        command_result+="Exim=${result}"$'\n'
    fi
    if result=$(LC_ALL=C sendmail -d0.1 -bt </dev/null 2>/dev/null | awk '$1 == "Version" { print $2 }') &&
       [[ "$result" =~ $version_pattern ]]; then
        command_result+="Sendmail=${result}"$'\n'
    fi

    if result=$(count_unix_daemons 'sendmail|exim|exim4|postfix'); then
        command_result+="식별한 메일 데몬 ${result}개"$'\n'
    else
        command_result+="메일 데몬 조회 불가"$'\n'
    fi
    case "$platform" in
        AIX)
            if service=$(LC_ALL=C lssrc -s sendmail 2>/dev/null | awk '
                $1 == "sendmail" && $NF ~ /^(active|inoperative)$/ { print $NF }
            ') && [[ -n "$service" ]]; then
                command_result+="Sendmail SRC ${service}"$'\n'
            else
                command_result+="Sendmail SRC 조회 불가"$'\n'
            fi
            ;;
        Solaris)
            if service=$(LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/network\/smtp(:|\/)/ && $1 ~ /^(online|degraded)$/ { running++ }
                END { if (!seen) exit 1; print running+0 }
            '); then
                command_result+="SMTP SMF 활성 상태 ${service}건"$'\n'
            else
                command_result+="SMTP SMF 조회 불가"$'\n'
            fi
            ;;
    esac

    command_result+="확인한 패키지 ${installed}개, 승인 목록에서 대조한 패키지 ${compared}개, 불일치 ${unmatched}개"
    if (( unmatched > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="설치된 메일 서버 패키지 버전이 해당 패키지의 기관 승인 버전과 일치하지 않습니다."
    fi
}
