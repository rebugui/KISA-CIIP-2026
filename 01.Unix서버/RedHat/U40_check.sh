#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-40
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 상
# @Title       : NFS 접근 통제
# @Description : NFS exports 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_linux_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${file}의 소유자와 권한을 확인할 수 없습니다."
    command_result=""
    local metadata listing
    if [[ -f "$file" ]] &&
       metadata="$(command_exec stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" &&
       [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
        local owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}"
        command_result="${file} 소유자 UID ${owner} (${name}), 권한 ${mode}"
        if { [[ "$owner" == 0 ]] || [[ "$allow_service_owners" == true && "$name" =~ ^(bin|sys)$ ]]; } && (( (8#$mode & ~(8#$allowed)) == 0 )); then
            if ! listing="$(command_exec LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
                [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
                command_result+=" / 확장 ACL 또는 권한 표시 확인 필요"
                inspection_summary="${file}의 유효 접근 권한을 확인하세요."
                return 0
            fi
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="${file} 소유자가 허용되며 권한이 ${allowed}의 허용 비트 범위에 있습니다."
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="${file} 소유자가 허용되지 않거나 ${allowed}의 허용 비트 범위를 벗어났습니다."
        fi
    fi
}



ITEM_ID="U-40"
ITEM_NAME="NFS 접근 통제"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="접근 권한이 없는 비인가자의 접근을 통제하기 위함"
GUIDELINE_THREAT="접근 통제 설정이 적절하지 않을 경우, 인증 절차 없이 비인가자가 디렉터리나 파일의 접근이 가능하며, 해당 공유 시스템에 원격으로 마운트하여 중요 파일을 변조하거나 유출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="접근 통제가 설정되어 있으며 NFS 설정 파일 접근 권한이 644 이하인 경우"
GUIDELINE_CRITERIA_BAD="접근 통제가 설정되어 있지 않고 NFS 설정 파일 접근 권한이 644를 초과하는 경우"
GUIDELINE_REMEDIATION="NFS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 불가피하게 사용 시 접근 통제 설정 및 NFS 설정 파일 접근 권한 644 설정"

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

    # 다른 계정의 프로세스가 숨겨질 수 있으므로 root만 중지를 확정한다.
    (( EUID == 0 )) || unknown=$((unknown + 1))
    command_read /proc/1/comm
    if { read -r init </proc/1/comm; } 2>/dev/null; then
        command_processes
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
        command_read /proc/fs/nfsd/threads
        if { read -r threads </proc/fs/nfsd/threads; } 2>/dev/null && [[ "$threads" =~ ^[0-9]+$ ]]; then
            (( 10#$threads == 0 )) || running=$((running + 1))
        else
            unknown=$((unknown + 1))
        fi
    fi

    if [[ "$init" == systemd ]]; then
        if states=$(command_exec LC_ALL=C systemctl list-units --all --plain --no-legend --type=service,socket "${units[@]}" 2>/dev/null) &&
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
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk -v names="$names" -v daemons="$daemons" '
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
        if result=$(command_exec LC_ALL=C awk '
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
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk -v off="$off" -v on="$on" -v names="$names" -v daemons="$daemons" -v standard="/etc/xinetd.d" '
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
    local state_label="확인 불가"
    case "$service_state" in running) state_label="실행 중" ;; stopped) state_label="중지" ;; esac
    service_evidence="- 서비스 상태: ${state_label} (실행·온디맨드 근거 ${running}건, 조회 불가 ${unknown}건)"
}

# 중지가 확인되면 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
apply_linux_service_state() {
    local label="$1"
    command_result+=$'\n'"${service_evidence}"
    if [[ "$service_state" == stopped ]]; then
        diagnosis_result="N/A"
        status="N/A"
        inspection_summary="${label} 서비스가 실행 중이 아니고 동작하는 온디맨드 기동 설정도 없어 해당 없음입니다(중지된 inetd·xinetd에 남은 설정은 참고)."
    elif [[ "$service_state" != running ]]; then
        command_result+=$'\n'"- 설정 점검 결과(참고): ${status} - ${inspection_summary}"
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="${label} 서비스의 실행 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요."
    fi
}

diagnose() {
    local status="" inspection_summary="" command_result=""
    local file counts rows=0 unrestricted=0 unsafe_options=0 bad_permissions=0 unknown=0
    local directory_evidence=""
    if [[ ( -e /etc/exports.d || -L /etc/exports.d ) &&
          ( ! -d /etc/exports.d || ! -r /etc/exports.d || ! -x /etc/exports.d ) ]]; then
        unknown=$((unknown + 1))
        directory_evidence=$'\n- /etc/exports.d: 확인 불가 (공유 설정 파일 목록 조회 실패)'
    fi
    for file in /etc/exports /etc/exports.d/*.exports; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_linux_root_file "$file" 0644
        # NFS 설정 파일은 접근 통제와 권한으로 판정한다(소유자만으로 취약 아님).
        if [[ "$diagnosis_result" == VULNERABLE && "$command_result" =~ 권한\ ([0-7]+)$ ]] &&
            (( (8#${BASH_REMATCH[1]} & ~8#644) == 0 )); then
            diagnosis_result="GOOD"
        fi
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1)) ;;
            MANUAL) unknown=$((unknown + 1)); continue ;;
        esac
        if counts="$(command_exec awk '
            { sub(/#.*/, "") }
            NF == 0 { next }
            { rows++ }
            /["\\]/ { unknown++; next }
            {
                for (i=2; i<=NF; i++) {
                    client=$i
                    sub(/[(].*$/, "", client)
                    if (client == "*" || client == "0.0.0.0/0" || client == "::/0" || client == "") broad++
                    if ($i ~ /[(,](no_root_squash|insecure)([,)]|$)/) unsafe++
                }
            }
            END { printf "%d:%d:%d:%d", rows, broad, unsafe, unknown }
        ' "$file" 2>/dev/null)" &&
           [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            rows=$((rows + BASH_REMATCH[1]))
            unrestricted=$((unrestricted + BASH_REMATCH[2]))
            unsafe_options=$((unsafe_options + BASH_REMATCH[3]))
            unknown=$((unknown + BASH_REMATCH[4]))
        else
            unknown=$((unknown + 1))
        fi
    done
    local ganesha_config="/etc/ganesha/ganesha.conf" ganesha_evidence="" ganesha_present=0
    if [[ -e "$ganesha_config" || -L "$ganesha_config" ]]; then
        ganesha_present=1
        audit_linux_root_file "$ganesha_config" 0644
        if [[ "$diagnosis_result" == VULNERABLE && "$command_result" =~ 권한\ ([0-7]+)$ ]] &&
            (( (8#${BASH_REMATCH[1]} & ~8#644) == 0 )); then
            diagnosis_result="GOOD"
        fi
        case "$diagnosis_result" in
            VULNERABLE) bad_permissions=$((bad_permissions + 1)) ;;
            MANUAL) unknown=$((unknown + 1)) ;;
        esac
        ganesha_evidence=" / NFS-Ganesha 기본 설정 파일 확인, 공유·클라이언트 정책은 추가 대조 필요"
    fi

    local exports active_exports
    if command -v dbus-send >/dev/null 2>&1 &&
       exports="$(command_exec LC_ALL=C dbus-send --system --print-reply --reply-timeout=2000 \
           --dest=org.ganesha.nfsd /org/ganesha/nfsd/ExportMgr \
           org.ganesha.nfsd.exportmgr.ShowExports 2>/dev/null)" &&
       active_exports="$(awk '
           /^[[:space:]]*uint16[[:space:]]+[0-9]+[[:space:]]*$/ && $2 > 0 { count++ }
           END { print count+0 }
       ' <<< "$exports")"; then
        ganesha_evidence+=" / NFS-Ganesha 실행 공유 ${active_exports}개"
    elif [[ -n "$ganesha_evidence" ]]; then
        ganesha_evidence+=" / NFS-Ganesha 실행 공유 조회 불가"
    fi

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="활성 NFS 공유의 클라이언트 제한과 권한을 기관 승인 목록에 대조하세요."
    printf -v command_result -- '- %s: %s\n' "공유 설정" "${rows}행" "전체 허용 또는 클라이언트 미지정" "${unrestricted}건" \
        "no_root_squash·insecure 옵션" "${unsafe_options}건" "설정 파일 권한 기준 미충족" "${bad_permissions}건" \
        "추가 확인 필요" "${unknown}건"
    command_result="${command_result%$'\n'}${directory_evidence}"
    if (( ganesha_present )); then
        command_result+=$'\n'"- NFS-Ganesha 설정(${ganesha_config}): 파일 있음 (공유·클라이언트 정책은 추가 대조 필요)"
    fi
    if [[ -n "${active_exports:-}" ]]; then
        command_result+=$'\n'"- NFS-Ganesha 실행 공유: ${active_exports}개"
    elif [[ -n "$ganesha_evidence" ]]; then
        command_result+=$'\n'"- NFS-Ganesha 실행 공유: 확인 불가 (D-Bus 조회 실패)"
    fi
    if (( bad_permissions > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="기본 NFS 설정 파일 중 0644 권한 기준을 벗어난 파일이 있습니다."
    fi

    local service_state="" service_evidence=""
    read_linux_service_state nfs
    if [[ "$ganesha_evidence" =~ 실행\ 공유\ [0-9]+개 ]]; then
        service_state=running
        service_evidence="- 서비스 상태: 실행 중 (NFS-Ganesha D-Bus 응답 확인)"
    fi
    apply_linux_service_state NFS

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
