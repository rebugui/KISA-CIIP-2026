#!/bin/bash

list_local_rpc_programs() {
    if command -v timeout >/dev/null 2>&1; then
        LC_ALL=C timeout 5 rpcinfo -p
    elif command -v gtimeout >/dev/null 2>&1; then
        LC_ALL=C gtimeout 5 rpcinfo -p
    elif command -v perl >/dev/null 2>&1; then
        LC_ALL=C perl -e 'alarm 5; exec @ARGV or exit 127' rpcinfo -p
    else
        return 1
    fi
}

audit_unix_rpc_evidence() {
    local platform="$1" inetd="$2" xinetd="$3"
    local names='(rpc[.-])?(cmsd|ttdbserverd?|sadmind|rusersd?|walld?|rwalld?|sprayd?|rstatd?|nisd|rexd?|pcnfsd|statd|ypupdated|rquotad?|kcms_server|cachefsd)'
    local service_pattern="^${names}$" result file name
    local legacy=0 unknown=0 registered="조회 불가"
    command_executed="inetd·xinetd의 구형 RPC 설정과 로컬 rpcinfo -p 목록 조회"
    if [[ -e "$inetd" || -L "$inetd" ]]; then
        if [[ -f "$inetd" ]] &&
           result=$(awk -v pattern="$service_pattern" '
               { name=$1; sub(/\/.*/, "", name) }
               name ~ pattern { count++ }
               END { print count+0 }
           ' "$inetd" 2>/dev/null); then
            legacy=$((legacy + result))
        else
            unknown=$((unknown + 1))
        fi
    fi
    if [[ -e "$xinetd" || -L "$xinetd" ]]; then
        if [[ -d "$xinetd" && -r "$xinetd" && -x "$xinetd" ]]; then
            for file in "$xinetd"/*; do
                name="${file##*/}"
                [[ "$name" =~ $service_pattern ]] || continue
                if [[ -f "$file" ]] &&
                   result=$(awk -F= '
                       { sub(/#.*/, "") }
                       tolower($1) ~ /^[[:space:]]*disable[[:space:]]*$/ {
                           gsub(/[[:space:]]/, "", $2)
                           print tolower($2)
                       }
                   ' "$file" 2>/dev/null); then
                    case "$result" in
                        no) legacy=$((legacy + 1)) ;;
                        yes) ;;
                        *) unknown=$((unknown + 1)) ;;
                    esac
                else
                    unknown=$((unknown + 1))
                fi
            done
        else
            unknown=$((unknown + 1))
        fi
    fi

    if [[ "$platform" == Solaris ]]; then
        command_executed+=" 및 inetadm SMF 상태 조회"
        if result=$(LC_ALL=C inetadm 2>/dev/null | awk -v pattern="$service_pattern" '
            $1 == "ENABLED" && $2 == "STATE" && $3 == "FMRI" { header=1; next }
            NF == 0 { next }
            $3 !~ /^svc:\// { invalid=1; next }
            {
                name=$3
                sub(/^svc:/, "", name)
                sub(/:.*/, "", name)
                sub(/^.*\//, "", name)
                if (name ~ pattern) {
                    if ($1 == "enabled") count++
                    else if ($1 != "disabled") invalid=1
                }
            }
            END { if (!header || invalid) exit 1; print count+0 }
        '); then
            legacy=$((legacy + result))
        else
            unknown=$((unknown + 1))
        fi
    fi

    if result=$(list_local_rpc_programs 2>/dev/null | awk '
        $1 == "program" && $2 == "vers" && $3 == "proto" && $4 == "port" { header=1; next }
        NF == 0 { next }
        $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^(tcp|udp)6?$/ && $4 ~ /^[0-9]+$/ { seen[$1]=1; next }
        { invalid=1 }
        END {
            if (!header || invalid) exit 1
            for (id in seen) n++
            print n+0
        }
    '); then
        registered="$result"
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 등록된 RPC 서비스의 업무상 필요 여부를 기관 승인 목록과 대조하세요."
    command_result="구형 RPC 활성 설정 ${legacy}건, 설정 추가 확인 ${unknown}건, 등록된 RPC 프로그램 종류 ${registered}"
    if (( legacy > 0 )); then
        inspection_summary="구형 RPC 활성 설정이 발견됐습니다. 실제 기동 상태와 업무상 필요 여부를 확인하세요."
    elif (( unknown == 0 )) && [[ "$registered" == 0 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 설정 및 로컬 RPC 등록 목록에서 활성 서비스를 찾지 못했습니다."
    fi
}
