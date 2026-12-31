#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-42
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : 불필요한 RPC 서비스 비활성화
# @Description : nfs-server, rpcbind 서비스 비활성화 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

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

# rpcinfo 실패 자체는 중지 근거가 아니다. 별도로 실행 상태와 포트를 확인한다.
rpc_runtime_absent() {
    local path name init="" units unit load state rest listeners
    (( EUID == 0 )) || return 1
    command_processes
    for path in /proc/[0-9]*/comm; do
        if ! { IFS= read -r name <"$path"; } 2>/dev/null; then
            [[ ! -d "${path%/comm}" ]] || return 1
            continue
        fi
        [[ "$path" != /proc/1/comm ]] || init="$name"
        case "$name" in
            rpcbind|portmap|rpc.*|nfsd|mountd|statd|rquotad|rstatd|rusersd|sprayd|rwalld|rexd|cmsd|ttdbserverd)
                command_result+=$'\n'"- RPC 프로세스: $name ($path)"
                return 1 ;;
        esac
    done
    [[ -n "$init" ]] || return 1
    command_result+=$'\n- RPC 프로세스: 없음'
    if [[ "$init" == systemd ]]; then
        units=$(command_exec LC_ALL=C systemctl list-units --all --plain --no-legend --type=service,socket \
            'rpc*' 'portmap*' 'nfs-server*' 'nfs-kernel-server*' 'nfs-mountd*' 'rstat*' 'rusers*' 'rquota*' 'rwall*' 'spray*' 'rexd*' 'cmsd*' 'ttdbserver*' 2>/dev/null) || return 1
        while read -r unit load state rest; do
            [[ -n "$unit" ]] || continue
            if [[ "$state" != inactive && "$state" != failed ]]; then
                command_result+=$'\n'"- RPC 유닛·소켓: $unit ($state)"
                return 1
            fi
        done <<< "$units"
        command_result+=$'\n- 활성 RPC 유닛·소켓: 없음'
    else
        command_result+=$'\n- RPC 유닛·소켓: systemd 미사용'
    fi
    listeners=$(linux_service_listeners rpc) || return 1
    if [[ -n "$listeners" ]]; then
        command_result+=$'\n- TCP·UDP 111 수신:\n'"$listeners"
        return 1
    fi
    command_result+=$'\n- TCP·UDP 111 수신: 없음'
}

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 등록된 RPC 서비스의 업무상 필요 여부를 기관 승인 목록과 대조하세요."
    local command_result=""
    local count file value rpc_output registrations="조회 불가"
    local legacy=0 unknown=0 rpc_rc=0
    local activated="" pending="" programs="" display entry
    command_read_files /etc/inetd.conf
    if [[ -e /etc/inetd.conf ]]; then
        if count="$(command_exec awk '
            /^[[:space:]]*#/ { next }
            $1 ~ /^(rpc[.])?(ttdbserverd?|rex(d|ec)?|rstatd?|rusersd?|sprayd?|rwalld?|rquotad?|cmsd)(\/.*)?$/ { print NR, $1 }
        ' /etc/inetd.conf 2>/dev/null)"; then
            while IFS= read -r entry; do
                [[ -n "$entry" ]] || continue
                legacy=$((legacy + 1))
                ciip_display_name display "$entry"
                activated+=$'\n'"  - /etc/inetd.conf:$display"
            done <<< "$count"
        else
            unknown=$((unknown + 1))
            pending+=$'\n  - /etc/inetd.conf'
        fi
    fi

    local xinetd=0 off=" "
    command_processes
    for file in /proc/[0-9]*/comm; do
        if { read -r value <"$file"; } 2>/dev/null && [[ "$value" == xinetd ]]; then xinetd=1; fi
    done
    if (( xinetd )) && [[ -f /etc/xinetd.conf ]]; then
        off=" $(command_exec awk '
            { sub(/#.*/, ""); gsub(/[+]?=/, " ") }
            $1 == "defaults" { defaults=1 }
            defaults && $1 == "disabled" { for (i=2; i<=NF; i++) printf "%s ", $i }
            /}/ { defaults=0 }
        ' /etc/xinetd.conf 2>/dev/null)" || off=" "
        # 아래에서 읽지 않는 포함 파일은 확인이 필요하다.
        if ! command_exec awk -v folder=/etc/xinetd.d '
            $1 == "include" || ($1 == "includedir" && $2 != folder && $2 != folder "/") { other=1 }
            END { exit other }
        ' /etc/xinetd.conf 2>/dev/null; then
            unknown=$((unknown + 1))
            pending+=$'\n  - /etc/xinetd.conf (다른 설정 파일을 포함하거나 조회 실패)'
        fi
    fi
    for file in /etc/xinetd.d/* /etc/xinetd.conf; do
        [[ -f "$file" ]] || continue
        case "${file##*/}" in
            rex|rexd|rstatd|rusersd|sprayd|rwalld|rquotad|rpc.cmsd|rpc.ttdbserverd) ;;
            *)
                # 실행 중인 xinetd의 서비스는 파일 이름이 아니라 service 행의 이름으로 찾는다.
                (( xinetd )) && [[ "$file" == /etc/xinetd.conf || "${file##*/}" != *.* && "$file" != *~ ]] || continue
                if ! value="$(command_exec awk -v off="$off" '
                    { sub(/#.*/, ""); gsub(/=/, " = ") }
                    $1 == "service" { name=$2; sub(/[{].*$/, "", name); row=NR; server=""; disabled=0; block=1 }
                    block && $1 == "server" { server=$NF; sub(/^.*\//, "", server) }
                    block && $1 == "disable" { disabled=(tolower($NF) == "yes") }
                    block && /}/ {
                        pattern="^((rpc[.-])?(cmsd|ttdbserverd?|rexd?|rstatd?|rusersd?|sprayd?|r?walld?|rquotad?|statd|nisd|pcnfsd|ypupdated)|sadmind|kcms_server|cachefsd)$"
                        if (!disabled && !index(off, " " name " ") && (name ~ pattern || server ~ pattern)) print row, name
                        block=0
                    }
                ' "$file" 2>/dev/null)"; then
                    unknown=$((unknown + 1))
                    pending+=$'\n'"  - $file"
                    continue
                fi
                while IFS= read -r entry; do
                    [[ -n "$entry" ]] || continue
                    legacy=$((legacy + 1))
                    ciip_display_name display "$file:$entry"
                    activated+=$'\n'"  - $display"
                done <<< "$value"
                continue ;;
        esac
        if value="$(command_exec awk -F= '{ sub(/#.*/, "") } tolower($1) ~ /^[[:space:]]*disable[[:space:]]*$/ { gsub(/[[:space:]]/, "", $2); print tolower($2) }' "$file" 2>/dev/null)"; then
            case "$value" in
                no) legacy=$((legacy + 1)); activated+=$'\n'"  - $file (disable=no)" ;;
                yes) ;;
                *) unknown=$((unknown + 1)); pending+=$'\n'"  - $file" ;;
            esac
        else
            unknown=$((unknown + 1))
            pending+=$'\n'"  - $file"
        fi
    done
    if rpc_output="$(command_exec LC_ALL=C rpcinfo -p 2>/dev/null)"; then
        if ! registrations="$(awk '
            NR == 1 && $1 == "program" && $2 == "vers" && $3 == "proto" && $4 == "port" { header=1; next }
            NF == 0 { next }
            $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ {
                if (!($1 in seen)) print $1 ($5 == "" ? "" : " " $5)
                seen[$1]=1; next
            }
            { invalid=1 }
            END {
                if (!header || invalid) exit 1
                for (id in seen) n++
                print n+0
            }
        ' <<< "$rpc_output")"; then
            registrations="조회 불가"
        else
            while [[ "$registrations" == *$'\n'* ]]; do
                ciip_display_name display "${registrations%%$'\n'*}"
                programs+=$'\n'"  - $display"
                registrations=${registrations#*$'\n'}
            done
        fi
    else
        rpc_rc=$?
    fi
    command_result="- 구형 RPC 활성 설정: ${legacy}건$activated"$'\n'"- 추가 확인이 필요한 설정: ${unknown}건$pending"
    if [[ "$registrations" == "조회 불가" ]]; then
        command_result+=$'\n- 등록된 RPC 프로그램 종류: 확인 불가 (조회 실패 또는 응답 형식 미확인)'
    else
        command_result+=$'\n'"- 등록된 RPC 프로그램 종류: ${registrations}개"
    fi
    command_result+="$programs"
    if (( legacy > 0 )); then
        inspection_summary="구형 RPC 활성 설정이 발견됐습니다. 실제 기동 상태와 업무상 필요 여부를 확인하세요."
    elif (( unknown == 0 )) && [[ "$registrations" == 0 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 기본 설정과 로컬 RPC 등록 정보에서 활성 서비스를 찾지 못했습니다."
    elif (( unknown == 0 && (rpc_rc == 1 || rpc_rc == 127) )) &&
         [[ -z "$rpc_output" ]] && rpc_runtime_absent; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="구형 RPC 활성 설정과 RPC 실행 근거가 없고 TCP·UDP 111 포트 수신도 없습니다."
    fi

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
