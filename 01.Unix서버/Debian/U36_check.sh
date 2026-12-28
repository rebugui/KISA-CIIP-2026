#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-36
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : r 계열 서비스 비활성화
# @Description : rlogin, rsh, rexec 서비스 비활성화 여부 확인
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
    command_executed="inetd·xinetd 설정, systemd 서비스·소켓 상태, 데몬 이름, 로컬 수신 포트 조회"
    local service file config listeners
    local enabled=0 unresolved=0
    local inetd_enabled=0 inetd_numeric=0 xinetd_scope=0

    command_ran "파일 존재 확인: /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d"
    if [[ -e /etc/inetd.conf || -L /etc/inetd.conf ]]; then
        if [[ -f /etc/inetd.conf ]] && config="$(command_ran "awk (대상 서비스 행) /etc/inetd.conf"; awk -v names="$names" -v ports="$port_pattern" -v daemons="$daemon_pattern" '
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
        if [[ ! -f /etc/xinetd.conf ]] || ! xinetd_scope="$(command_ran "awk (include·service 행) /etc/xinetd.conf"; awk -v names="$names" -v standard="/etc/xinetd.d" '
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
        xinetd_disabled=" $(command_ran "awk (defaults disabled) /etc/xinetd.conf"; awk '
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
            if [[ -f "$file" ]] && config="$(command_ran "awk (service·disable 행) /etc/xinetd.d/*"; awk -v names="$names" -v base="${file##*/}" -v services="${services[*]}" '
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
        command_ran "systemctl is-active $service.service $service.socket"
        systemctl is-active --quiet "$service.service" "$service.socket" 2>/dev/null || state_rc=$?
        case "$state_rc" in
            0) enabled=$((enabled + 1)) ;;
            3|4|127) ;;
            *) if [[ -z "$daemon_pattern" || ! -r /proc/1/comm || "$(</proc/1/comm)" == systemd ]]; then unresolved=$((unresolved + 1)); fi ;;
        esac
    done

    local process_file process_name
    if [[ -n "$daemon_pattern" && -r /proc/self/comm ]]; then
        command_ran "/proc/*/comm 읽기"
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" =~ $daemon_pattern ]]; then
                enabled=$((enabled + 1))
            fi
        done
    fi

    if (( xinetd_no > 0 )) && [[ -r /proc/self/comm ]]; then
        command_ran "/proc/*/comm 읽기"
        for process_file in /proc/[0-9]*/comm; do
            if { read -r process_name <"$process_file"; } 2>/dev/null && [[ "$process_name" == xinetd ]]; then
                xinetd_running=1
            fi
        done
    fi

    local ports=0
    if listeners="$(command_ran "ss -H -tuln"; ss -H -tuln 2>/dev/null)"; then
        ports="$(awk -v ports="$port_pattern" -v tcp_only="$tcp_only" '!(tcp_only && $1 ~ /^udp/) && $5 ~ (":(" ports ")$") { n++ } END { print n+0 }' <<< "$listeners")"
    elif [[ -r /proc/net/tcp && -r /proc/net/udp ]]; then
        local -a tables=(/proc/net/tcp /proc/net/udp)
        for file in /proc/net/tcp6 /proc/net/udp6; do
            [[ ! -r "$file" ]] || tables+=("$file")
        done
        if ! ports="$(command_ran "awk (수신 포트) ${tables[*]}"; awk -v ports="$port_pattern" -v tcp_only="$tcp_only" '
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
            unresolved=$((unresolved + 1))
        fi
    else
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
    command_result="대상 서비스 활성 근거 ${enabled}건, 설정 확인 필요 ${unresolved}건, 해당 기본 포트 수신 ${ports}건"
    if (( directory_unresolved )); then
        command_result+=" / /etc/xinetd.d 경로 접근 불가: 디렉터리 검색 권한과 설정 파일 확인 필요"
    fi
    if (( inetd_numeric > 0 )); then
        command_result+=" / inetd 숫자 포트의 서비스 확인 필요"
    fi
    if (( xinetd_scope > 0 )); then
        command_result+=" / xinetd 추가 설정 범위 확인 필요"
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



ITEM_ID="U-36"
ITEM_NAME="r 계열 서비스 비활성화"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="r-command 사용을 통한 원격 접속은 NET Backup 또는 클러스터 링 등 용도로 사용되기도하나, 인증 없이 관리자 원격 접속이 가능하여 이에 대한 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="rlogin, rsh, rexec 등의 r-command를 이용하여 원격에서 인증 절차 없이 터미널 접속, 쉘 명령어를 실행이 가능한 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 r 계열 서비스가 비활성화된 경우"
GUIDELINE_CRITERIA_BAD="불필요한 r 계열 서비스가 활성화된 경우"
GUIDELINE_REMEDIATION="불필요한 r 계열 서비스 중지 및 비활성화 설정 ※ NET Backup 등 특별한 용도로 사용하지 않는다면 shell(514), login(513), exec(512)서비스 중 지 ※ rlogin, rsh, rexec 서비스는 backup, 클러스터 링 등의 용도로 종종 사용되고 있으므로 해당 서 비 스 사용 유무를 확인하여 미사용 시 서비스 중지 ※ /etc/hosts.equiv 또는 \$HOME/.rhosts 파일을 통해 해당 서비스 사용 여부 확인 (파일이 존재하지 않거나 해당 파일 내에 설정이 없다면 사용하지 않는 것으로 간주)"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행


diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_linux_inet_services 'rlogin|rsh|rexec|login|shell|exec' '512|513|514' '^(in[.])?(rlogind|rshd|rexecd)$' rlogin rsh rexec login shell exec
    if [[ "$diagnosis_result" == VULNERABLE ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="r 계열 서비스가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다. 기관이 승인한 용도가 없으면 취약이므로 비활성화하세요."
    fi

    # 가이드 참고의 r-command에는 rsync가 포함된다.
    if [[ "$diagnosis_result" == GOOD ]]; then
        local rsync_active=0 rsync_file
        command_ran "systemctl is-active rsync.service rsyncd.service rsyncd.socket"
        systemctl is-active --quiet rsync.service rsyncd.service rsyncd.socket 2>/dev/null && rsync_active=1
        for rsync_file in /etc/xinetd.d/* /etc/inetd.conf; do
            [[ -f "$rsync_file" && -r "$rsync_file" ]] || continue
            command_ran "awk (rsync 설정) $rsync_file"
            if awk '
                { sub(/#.*/, "") }
                $1 == "service" { current=$2; next }
                $1 ~ /^}/ { current=""; next }
                current == "rsync" && $0 ~ /disable[[:space:]]*=[[:space:]]*no/ { found=1 }
                $1 == "rsync" && NF >= 6 { found=1 }
                END { exit !found }
            ' "$rsync_file" 2>/dev/null; then rsync_active=1; fi
        done
        if (( rsync_active )); then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="rsync 서비스가 활성 상태입니다. 업무상 필요 여부와 접근 통제를 확인하세요."
        fi
        command_executed+="; rsync 서비스·설정 확인"
    fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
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
