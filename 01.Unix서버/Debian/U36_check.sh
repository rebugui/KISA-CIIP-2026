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

source "$SCRIPT_DIR/lib/linux_report_details.sh" || exit 1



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
    local status="" inspection_summary="" command_result=""
    audit_linux_inet_services 'rlogin|rsh|rexec|login|shell|exec' '512|513|514' '^(in[.])?(rlogind|rshd|rexecd)$' rlogin rsh rexec login shell exec
    if [[ "$diagnosis_result" == VULNERABLE ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="r 계열 서비스가 활성 상태이거나 실행 가능한 설정으로 등록되어 있습니다. 기관이 승인한 용도가 없으면 취약이므로 비활성화하세요."
    fi

    # 가이드 참고의 r-command에는 rsync가 포함된다.
    if [[ "$diagnosis_result" == GOOD ]]; then
        local rsync_active=0 rsync_file rsync_details="" display
        local name argument daemon rsync_process=0 xinetd=0 off=" "
        local -a rsync_files=(/etc/xinetd.d/* /etc/inetd.conf)
        if command_exec systemctl is-active --quiet rsync.service rsyncd.service rsyncd.socket 2>/dev/null; then
            rsync_active=1
            rsync_details+=$'\n  - rsync.service 또는 rsyncd.service 또는 rsyncd.socket (활성)'
        fi
        # rsync 클라이언트와 SSH로 시작한 rsync --server는 서비스로 보지 않는다.
        command_processes
        for rsync_file in /proc/[0-9]*/comm; do
            { read -r name <"$rsync_file"; } 2>/dev/null || continue
            [[ "$name" != xinetd ]] || xinetd=1
            [[ "$name" == rsync ]] || continue
            rsync_process=1 daemon=0
            command_read -0 "${rsync_file%comm}cmdline"
            { while IFS= read -r -d '' argument; do
                case "$argument" in
                    --server) daemon=0; break ;;
                    --daemon) daemon=1 ;;
                esac
            done <"${rsync_file%comm}cmdline"; } 2>/dev/null || continue
            if (( daemon )); then
                rsync_active=1
                name="${rsync_file%/comm}"
                rsync_details+=$'\n'"  - rsync --daemon (PID ${name##*/}, 실행 중)"
            fi
        done
        if (( rsync_process && ! rsync_active )) &&
           { command_exec ss -H -tln 2>/dev/null || command_exec cat /proc/net/tcp /proc/net/tcp6 2>/dev/null || :; } |
               awk '$4 ~ /:873$/ || ($4 == "0A" && $2 ~ /:0369$/) { found=1 } END { exit !found }'; then
            rsync_active=1
            rsync_details+=$'\n  - TCP 873 수신 (rsync 프로세스 실행 중)'
        fi
        if (( xinetd )) && [[ -f /etc/xinetd.conf ]]; then
            rsync_files+=(/etc/xinetd.conf)
            off=" $(command_exec awk '
                { sub(/#.*/, ""); gsub(/[+]?=/, " ") }
                $1 == "defaults" { defaults=1 }
                defaults && $1 == "disabled" { for (i=2; i<=NF; i++) printf "%s ", $i }
                /}/ { defaults=0 }
            ' /etc/xinetd.conf 2>/dev/null)" || off=" "
        fi
        for rsync_file in "${rsync_files[@]}"; do
            [[ -f "$rsync_file" && -r "$rsync_file" ]] || continue
            if command_exec awk '
                { sub(/#.*/, "") }
                $1 == "service" { current=$2; next }
                $1 ~ /^}/ { current=""; next }
                current == "rsync" && $0 ~ /disable[[:space:]]*=[[:space:]]*no/ { found=1 }
                NF >= 6 && ($1 == "rsync" || $3 ~ /^(tcp|udp)/ && $6 ~ /(^|\/)rsync$/) { found=1 }
                END { exit !found }
            ' "$rsync_file" 2>/dev/null; then
                rsync_active=1
                ciip_display_name display "$rsync_file"
                rsync_details+=$'\n'"  - $display (rsync)"
            # xinetd는 disable이 없으면 서비스를 켠다. 이름에 점이 있거나 ~로 끝나는 파일은 읽지 않는다.
            # 서비스 이름이 달라도 server에 적은 실행 파일이 rsync이면 같은 서비스다.
            elif (( xinetd )) && [[ "$rsync_file" != /etc/inetd.conf ]] &&
                 [[ "$rsync_file" == /etc/xinetd.conf || "${rsync_file##*/}" != *.* && "$rsync_file" != *~ ]] &&
                 command_exec awk -v disabled="$off" '
                    { sub(/#.*/, ""); gsub(/=/, " = ") }
                    $1 == "service" { name=$2; sub(/[{].*$/, "", name); server=""; off=0; block=1 }
                    block && $1 == "server" { server=$NF; sub(/^.*\//, "", server) }
                    block && $1 == "disable" { off=(tolower($NF) == "yes") }
                    block && /}/ { if (!off && !index(disabled, " " name " ") && (name == "rsync" || server == "rsync")) found=1; block=0 }
                    END { exit !found }
                 ' "$rsync_file" 2>/dev/null; then
                rsync_active=1
                ciip_display_name display "$rsync_file"
                rsync_details+=$'\n'"  - $display (rsync, disable=yes 설정 없음)"
            fi
        done
        command_result+=$'\n'"- rsync: $( (( rsync_active )) && echo '활성 (서비스 실행 또는 inetd·xinetd 설정)' || echo '활성 근거 없음')"
        command_result+="$rsync_details"
        if (( rsync_active )); then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="rsync 서비스가 활성 상태입니다. 업무상 필요 여부와 접근 통제를 확인하세요."
        fi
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
