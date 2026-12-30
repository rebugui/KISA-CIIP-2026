#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-42
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : 불필요한 RPC 서비스 비활성화
# @Description : RPC 등록 프로그램과 활성 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

# rpcinfo 미설치 또는 무응답일 때만 독립적인 중지 근거를 확인한다.
rpc_stopped() {
    local daemons="$1" result protocol state
    (( EUID == 0 )) || return 1
    [[ "$inet_rpc" == 0 ]] || daemons+="|inetd"
    if ! result=$(count_unix_daemons "$daemons|rpcbind|portmap|rpc[.].*|nfsd|mountd|lockd|ypbind|ypserv" details); then
        command_result+=$'\n- RPC 프로세스: 조회 불가'
        return 1
    fi
    command_result+="${result#"${result%%$'\n'*}"}"
    [[ "$result" == 0 ]] || return 1
    command_result+=$'\n- 대상 RPC 프로세스: 없음'
    local file=/etc/rc.config.d/nfsconf variable
    if [[ -f "$file" ]]; then
        for variable in NFS_CLIENT NFS_SERVER; do
            state=$(read_unix_startup_switch "$file" "$variable") || state="조회 불가"
            command_result+=$'\n'"- 기동 설정(참고): $file $variable=${state:-미선언}"
        done
    fi
    for protocol in TCP UDP; do
        if ! result=$(count_unix_service_ports "$protocol" 111); then
            command_result+=$'\n'"- $protocol 111: 조회 불가"
            return 1
        fi
        command_result+=$'\n'"- $protocol 111: ${result}건"
        [[ "$result" == 0 ]] || return 1
    done
}


audit_unix_rpc_evidence() {
    local platform="$1" inetd="$2" xinetd="$3"
    local names='(rpc[.-])?(cmsd|ttdbserverd?|sadmind|rusersd?|walld?|rwalld?|sprayd?|rstatd?|nisd|rexd?|pcnfsd|statd|ypupdated|rquotad?|kcms_server|cachefsd)'
    local service_pattern="^${names}$" result file name
    local legacy=0 unknown=0 registered="조회 불가"
    local details="" display response rc=0 inet_rpc=unknown
    if [[ -e "$inetd" || -L "$inetd" ]]; then
        if [[ -f "$inetd" ]] &&
           result=$(command_exec awk -v pattern="$service_pattern" '
               # 끝의 역슬래시로 이어진 행을 합친다. 주석 행은 다음 행을 삼키지 않게 그대로 둔다.
               { row=NR; while ($0 ~ /^[^#]*[\\]$/ && (getline more) > 0) { sub(/[\\]$/, " "); $0=$0 more } }
               { name=$1; sub(/\/.*/, "", name) }
               # HP-UX는 첫 필드가 rpc이고 여섯째 필드가 서버 프로그램이다.
               $1 == "rpc" { name=$6; sub(/^.*\//, "", name) }
               name ~ pattern { count++; list=list "\n- inetd.conf:" row " " name }
               $1 !~ /^#/ && tolower($3) ~ /(^|\/)rpc(\/|$)/ { rpc++ }
               END { printf "%d:%d%s", count, rpc, list }
           ' "$inetd" 2>/dev/null); then
            legacy="${result%%:*}"
            inet_rpc="${result%%$'\n'*}"
            details+="${result#"$inet_rpc"}"
            inet_rpc="${inet_rpc#*:}"
            if (( inet_rpc > 0 )); then
                details+=$'\n'"- inetd.conf RPC 프로토콜: ${inet_rpc}건"
            fi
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
                   result=$(command_exec awk -F= '
                       { sub(/#.*/, "") }
                       tolower($1) ~ /^[[:space:]]*disable[[:space:]]*$/ {
                           gsub(/[[:space:]]/, "", $2)
                           print tolower($2)
                       }
                   ' "$file" 2>/dev/null); then
                    case "$result" in
                        no)
                            legacy=$((legacy + 1))
                            ciip_display_name display "$file"
                            details+=$'\n'"- xinetd: $display (disable = no)"
                            ;;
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
        if result=$(command_exec LC_ALL=C inetadm 2>/dev/null | awk -v pattern="$service_pattern" '
            $1 == "ENABLED" && $2 == "STATE" && $3 == "FMRI" { header=1; next }
            NF == 0 { next }
            $3 !~ /^svc:\// { invalid=1; next }
            {
                name=$3
                sub(/^svc:/, "", name)
                sub(/:.*/, "", name)
                sub(/^.*\//, "", name)
                if (name ~ pattern) {
                    if ($1 == "enabled") { count++; list=list "\n- inetadm: " $3 }
                    else if ($1 != "disabled") invalid=1
                }
            }
            END { if (!header || invalid) exit 1; print (count+0) list }
        '); then
            legacy=$((legacy + ${result%%$'\n'*}))
            details+="${result#"${result%%$'\n'*}"}"
        else
            unknown=$((unknown + 1))
        fi
    fi

    response=$(command_exec LC_ALL=C rpcinfo -p </dev/null 2>/dev/null) || rc=$?
    if (( rc == 0 )) && result=$(awk '
        $1 == "program" && $2 == "vers" && $3 == "proto" && $4 == "port" { header=1; next }
        NF == 0 { next }
        $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^(tcp|udp)6?$/ && $4 ~ /^[0-9]+$/ {
            if (!($1 in seen)) ids[++n]=$1
            seen[$1]=1
            if ($5 ~ /^[[:alnum:]_.-]+$/) service[$1]=$5
            next
        }
        { invalid=1 }
        END {
            if (!header || invalid) exit 1
            print n+0
            for (i=1; i<=n; i++) {
                id=ids[i]
                print "- RPC 프로그램: " id (service[id] == "" ? "" : " " service[id])
            }
        }
    ' <<< "$response"); then
        registered="${result%%$'\n'*}"
        details+="${result#"$registered"}"
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 등록된 RPC 서비스의 업무상 필요 여부를 기관 승인 목록과 대조하세요."
    printf -v command_result -- '- 구형 RPC 활성 설정: %s건\n- 설정 추가 확인: %s건\n- 등록된 RPC 프로그램 종류: %s' "$legacy" "$unknown" "$registered"
    command_result+="$details"
    if (( legacy > 0 )); then
        inspection_summary="구형 RPC 활성 설정이 발견됐습니다. 실제 기동 상태와 업무상 필요 여부를 확인하세요."
    elif (( unknown == 0 )) && [[ "$registered" == 0 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 설정 및 로컬 RPC 등록 목록에서 활성 서비스를 찾지 못했습니다."
    elif (( unknown == 0 && (rc == 1 || rc == 127) )) && [[ -z "$response" ]] && rpc_stopped "$names"; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="활성 RPC 설정이나 대상 프로세스가 없고 TCP·UDP 111 포트 수신도 없습니다."
    fi
}



ITEM_ID="U-42"
ITEM_NAME="불필요한 RPC 서비스 비활성화"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="많은 취약점(버퍼 오버 플로우, DoS, 원격 실행 등)이 존재하는 RPC 서비스를 비활성화하여 시스템의 보안성을 높이기 위함"
GUIDELINE_THREAT="RPC 서비스의 취약점을 통해 비인가자가 root 권한 획득 및 각종 공격을 시도할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 RPC 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="불필요한 RPC 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="불필요한 RPC 서비스 중지 및 비활성화 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행

diagnose() {
    local status="" inspection_summary="" command_result=""
    audit_unix_rpc_evidence HP-UX /etc/inetd.conf /etc/xinetd.d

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
