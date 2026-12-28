#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-55
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : FTP 계정 shell 제한
# @Description : FTP 계정의 Shell 제한 설정 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-55"
ITEM_NAME="FTP 계정 shell 제한"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="FTP 계정의 쉘을 통한 시스템 접근을 차단하기 위함"
GUIDELINE_THREAT="FTP 기본 계정에 쉘이 부여될 경우, 비인가자가 해당 기본 계정으로 시스템에 접근할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여된 경우"
GUIDELINE_CRITERIA_BAD="FTP 계정에 /bin/false(/sbin/nologin)쉘이 부여되어 있지 않은 경우"
GUIDELINE_REMEDIATION="FTP 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 FTP 서비스 사용 시 FTP 계정에 /bin/false 쉘부여 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
# 점검 대상 서비스의 상태: running(실행·온디맨드 등록), stopped, unknown.
read_linux_service_state() {
    local kind="$1"
    local daemons names result init="" file process_name threads states
    local running=0 unknown=0 readable=0 inetd=0 xinetd=0 off=" " on=" "
    local units=()
    case "$kind" in
        nfs)
            daemons='nfsd|rpc[.]nfsd|mountd|rpc[.]mountd|ganesha[.]nfsd|unfsd'
            names='nfs|nfsd|mountd'
            units=('nfs-server*' 'nfs-kernel-server*' 'nfs-ganesha*' 'nfs-mountd*' 'rpc-mountd*')
            ;;
        ftp)
            daemons='(in[.])?(ftpd|vsftpd|proftpd|pure-ftpd|wu-ftpd)'
            names='ftp'
            units=('vsftpd*' 'proftpd*' 'pure-ftpd*' 'wu-ftpd*' 'ftp*')
            ;;
        snmp)
            daemons='snmpd|snmptrapd'
            names='snmp|snmpd|snmptrap'
            units=('snmpd*' 'snmptrapd*' 'net-snmp*')
            ;;
    esac
    service_query="/proc 프로세스, systemctl 서비스·소켓 상태, inetd.conf·inetd.d·xinetd 설정"
    [[ "$kind" != nfs ]] || service_query+=", /proc/fs/nfsd/threads"

    # 다른 계정의 프로세스가 숨겨질 수 있으므로 root만 중지를 확정한다.
    (( EUID == 0 )) || unknown=$((unknown + 1))
    if { read -r init </proc/1/comm; } 2>/dev/null; then
        command_ran "/proc/[0-9]*/comm 읽기"
        for file in /proc/[0-9]*/comm; do
            { read -r process_name <"$file"; } 2>/dev/null || continue
            readable=$((readable + 1))
            [[ ! "$process_name" =~ ^(${daemons})$ ]] || running=$((running + 1))
            case "$process_name" in
                xinetd) xinetd=1 ;;
                inetd|openbsd-inetd|inetutils-inetd) inetd=1 ;;
            esac
        done
    fi
    (( readable > 0 )) || unknown=$((unknown + 1))

    if [[ "$kind" == nfs && -e /proc/fs/nfsd/threads ]]; then
        if { read -r threads </proc/fs/nfsd/threads; } 2>/dev/null && [[ "$threads" =~ ^[0-9]+$ ]]; then
            (( 10#$threads == 0 )) || running=$((running + 1))
        else
            unknown=$((unknown + 1))
        fi
    fi

    if [[ "$init" == systemd ]]; then
        if states=$(command_ran "systemctl list-units --all --plain --no-legend --type=service,socket ${units[*]}"; LC_ALL=C systemctl list-units --all --plain --no-legend --type=service,socket "${units[@]}" 2>/dev/null) &&
           result=$(awk '
               NF == 0 { next }
               $3 == "active" || $3 == "reloading" { active++; next }
               $3 != "inactive" && $3 != "failed" { unknown++ }
               END { printf "%d %d", active, unknown }
           ' <<< "$states"); then
            running=$((running + ${result% *}))
            unknown=$((unknown + ${result#* }))
        else
            unknown=$((unknown + 1))
        fi
    fi

    # 실행 중인 슈퍼데몬의 기본 설정이 없으면 다른 설정 경로를 쓰는 것이다.
    (( inetd == 0 )) || [[ -f /etc/inetd.conf ]] || unknown=$((unknown + 1))
    (( xinetd == 0 )) || [[ -f /etc/xinetd.conf ]] || unknown=$((unknown + 1))

    # 실행 중인 슈퍼데몬의 설정만 센다. 중지된 inetd·xinetd에 남은 설정은 서비스를 제공하지 않는다.
    # xinetd도 -inetd_compat로 inetd.conf를 읽을 수 있어, 그 경우의 설정 행은 확인 불가로 센다.
    local entries=()
    (( inetd == 0 && xinetd == 0 )) || entries=(/etc/inetd.conf)
    if (( inetd || xinetd )) && [[ -e /etc/inetd.d || -L /etc/inetd.d ]]; then
        [[ -d /etc/inetd.d && -r /etc/inetd.d && -x /etc/inetd.d ]] || unknown=$((unknown + 1))
        entries+=(/etc/inetd.d/*)
    fi
    for file in ${entries[@]+"${entries[@]}"}; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_ran "awk $file"; LC_ALL=C awk -v names="$names" -v daemons="$daemons" '
            { sub(/#.*/, "") }
            NF == 0 { next }
            {
                service=$1
                sub(/^.+:/, "", service)
                found=(service ~ ("^(" names ")(/(tcp|udp)6?)?$"))
                for (i=2; i<=NF; i++) {
                    program=$i
                    sub(/^.*\//, "", program)
                    if (program ~ ("^(" daemons ")$")) found=1
                }
                if (found) count++
            }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            if (( inetd )); then
                running=$((running + result))
            else
                unknown=$((unknown + result))
            fi
        else
            unknown=$((unknown + 1))
        fi
    done

    entries=()
    (( xinetd == 0 )) || entries=(/etc/xinetd.conf)
    # defaults의 disabled·enabled 목록을 적용한다.
    if (( xinetd )) && [[ -f /etc/xinetd.conf ]]; then
        if result=$(command_ran "awk (defaults disabled·enabled) /etc/xinetd.conf"; LC_ALL=C awk '
            { sub(/#.*/, ""); gsub(/[+]=/, " = "); gsub(/=/, " = ") }
            $1 == "defaults" { defaults=1 }
            defaults && ($1 == "disabled" || $1 == "enabled") {
                for (i=2; i<=NF; i++) if ($i != "=") list[$1]=list[$1] $i " "
            }
            /}/ { defaults=0 }
            END { printf "%s|%s", list["disabled"], list["enabled"] }
        ' /etc/xinetd.conf 2>/dev/null); then
            off=" ${result%%|*}" on=" ${result#*|}"
        else
            unknown=$((unknown + 1))
        fi
    fi
    if (( xinetd )) && [[ -e /etc/xinetd.d || -L /etc/xinetd.d ]]; then
        [[ -d /etc/xinetd.d && -r /etc/xinetd.d && -x /etc/xinetd.d ]] || unknown=$((unknown + 1))
        entries+=(/etc/xinetd.d/*)
    fi
    for file in ${entries[@]+"${entries[@]}"}; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_ran "awk $file"; LC_ALL=C awk -v off="$off" -v on="$on" -v names="$names" -v daemons="$daemons" -v standard="/etc/xinetd.d" '
            { sub(/#.*/, ""); gsub(/=/, " = ") }
            $1 == "include" { doubt++ }
            $1 == "includedir" { sub(/\/+$/, "", $2); if ($2 != standard) doubt++ }
            $1 == "service" { name=$2; sub(/[{]$/, "", name); block=1; disabled=0; server=""; id="" }
            block && $1 == "id" { id=$NF }
            block && $1 == "server" { server=$NF; sub(/^.*\//, "", server) }
            block && $1 == "disable" { disabled=(tolower($NF) == "yes") }
            block && /}/ {
                key=" " (id == "" ? name : id) " "
                if (index(off, key) || (on != " " && !index(on, key))) disabled=1
                if (!disabled && (name ~ ("^(" names ")$") || server ~ ("^(" daemons ")$"))) count++
                block=0
            }
            END { if (block) doubt++; printf "%d %d", count, doubt }
        ' "$file" 2>/dev/null); then
            running=$((running + ${result% *}))
            unknown=$((unknown + ${result#* }))
        else
            unknown=$((unknown + 1))
        fi
    done
    [[ -x /etc ]] || unknown=$((unknown + 1))

    service_state=unknown
    if (( running > 0 )); then
        service_state=running
    elif (( unknown == 0 )); then
        service_state=stopped
    fi
    service_evidence="서비스 상태(${kind}): ${service_state}, 실행·온디맨드 근거 ${running}건, 조회 불가 ${unknown}건"
}

# 중지가 확인되면 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
apply_linux_service_state() {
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

diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 FTP 서비스 계정과 해당 계정의 로그인 셸을 확인하세요."
    local command_result="" command_executed="로컬 FTP 계정과 vsftpd·ProFTPD 서비스 계정의 로그인 셸 조회"
    local config file result configured username entry matched blocked_missing checked=0 violations=0 unresolved=0
    local -A accounts=([ftp]=1 [anonymous]=1)
    for config in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$config" ]] || continue
        if configured="$(command_ran "awk $config"; awk '
            /^[[:space:]]*(ftp_username|guest_username|guest_enable)[[:space:]]*=/ {
                key=$0; sub(/=.*/, "", key); gsub(/[[:space:]]/, "", key)
                value=$0; sub(/^[^=]*=[[:space:]]*/, "", value); sub(/[[:space:]]+$/, "", value)
                settings[key]=value
            }
            END {
                if (settings["ftp_username"] != "") print settings["ftp_username"]
                guest=settings["guest_enable"]
                if (guest == "YES") print ("guest_username" in settings ? settings["guest_username"] : "ftp")
                else if (guest != "" && guest != "NO") print "?"
            }
        ' "$config" 2>/dev/null)"; then
            while IFS= read -r username; do
                [[ -n "$username" ]] || continue
                if [[ "$username" =~ ^[A-Za-z0-9_.-]+$ ]]; then
                    accounts["$username"]=2
                else
                    unresolved=$((unresolved + 1))
                fi
            done <<< "$configured"
        else
            unresolved=$((unresolved + 1))
        fi
    done
    for file in "/etc/proftpd.conf" "/etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_ran "awk $file"; LC_ALL=C awk '
            tolower($1) == "include" { print "?" }
            $1 ~ /^<\// {
                if (!depth) { print "?"; next }
                if (anonymous_depth == depth) {
                    if (tolower($1) == "</anonymous>" && account != "") print account
                    else print "?"
                    anonymous_depth=0
                }
                if (conditional[depth]) active_conditions--
                delete conditional[depth]
                depth--
                next
            }
            $1 ~ /^</ {
                depth++
                if (tolower($1) ~ /^<if/) {
                    conditional[depth]=1
                    active_conditions++
                }
                if (tolower($1) == "<anonymous") {
                    anonymous_depth=depth
                    account=(active_conditions ? "?" : "")
                }
                next
            }
            anonymous_depth && tolower($1) == "user" {
                value=$2
                if (value ~ /^"[^"]+"$/) value=substr(value, 2, length(value)-2)
                if (depth != anonymous_depth || value !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ ||
                    (account != "" && account != value)) account="?"
                else account=value
            }
            END { if (depth) print "?" }
        ' "$file" 2>/dev/null); then
            while IFS= read -r username; do
                [[ -n "$username" ]] || continue
                if [[ "$username" == "?" ]]; then unresolved=$((unresolved + 1)); else accounts["$username"]=2; fi
            done <<< "$result"
        else
            unresolved=$((unresolved + 1))
        fi
    done

    if [[ -r /etc/passwd ]]; then
        for username in "${!accounts[@]}"; do
            if ! entry="$(command_ran "awk -F: (계정 셸) /etc/passwd"; awk -F: -v name="$username" '
                $1 == name && NF == 7 {
                    n++
                    if ($7 !~ /^(\/bin\/false|\/usr\/bin\/false|\/sbin\/nologin|\/usr\/sbin\/nologin)$/) bad++
                }
                END { print n+0, bad+0 }
            ' /etc/passwd)"; then
                unresolved=$((unresolved + 1))
                continue
            fi
            read -r matched blocked_missing <<< "$entry"
            if (( matched == 1 || blocked_missing > 0 )); then
                checked=$((checked + 1))
                if (( blocked_missing > 0 )); then violations=$((violations + 1)); fi
            elif (( matched > 1 )); then
                unresolved=$((unresolved + 1))
            elif [[ "${accounts[$username]}" == 2 ]]; then
                unresolved=$((unresolved + 1))
            fi
        done
        command_result="확인된 로컬 FTP 계정 ${checked}개, 로그인 차단 셸 미설정 ${violations}개, 추가 확인 ${unresolved}건"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 FTP 계정에 로그인 차단 셸이 설정되어 있지 않습니다."
        elif (( checked > 0 && unresolved == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 로컬 FTP 계정에 로그인 차단 셸이 설정되어 있습니다."
        fi
    fi

    local service_state="" service_evidence="" service_query=""
    read_linux_service_state ftp
    apply_linux_service_state FTP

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
