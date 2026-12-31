#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-35
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 상
# @Title       : 공유 서비스에 대한 익명 접근 제한 설정
# @Description : FTP 익명 접근 제한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

count_unix_share_settings() {
    local file="$1" label="$2" pattern="$3" result
    [[ -e "$file" || -L "$file" ]] || return 0
    command_read_files "$file"
    if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk -v pattern="$pattern" '
        {
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+#.*/, "")
            line=tolower($0)
        }
        /^\[[^]]+\]/ && FILENAME ~ /\/smb[.]conf$/ {
            section=substr($0,1,index($0,"]"))
        }
        FILENAME ~ /\/dfstab$/ {
            section=(joined ? "앞 행에서 이어짐" : "anon 미지정")
            joined=(line ~ /\\$/)
            if (joined) section="다음 행에 이어짐"
            if (match(line, /([-,"\047[:space:]]|-o)anon=[^,"\047[:space:]]*/)) {
                section=substr(line, RSTART, RLENGTH); sub(/^.*anon=/, "anon=", section)
            }
        }
        line !~ /^[#;]/ && line ~ pattern {
            count++
            print "  -", NR "행" (section=="" ? "" : " " section)
        }
        END { print count+0 }
    ' "$file" 2>/dev/null); then
        command_result+="- ${label}: ${result##*$'\n'}건"$'\n'
        command_result+="  파일 $file"$'\n'
        if [[ "$result" == *$'\n'* ]]; then command_result+="${result%$'\n'*}"$'\n'; fi
    else
        command_result+="- ${label} ($file): 조회 불가"$'\n'
    fi
}

audit_unix_share_access() {
    local platform="$1" etc="$2" file result
    local guest only mapping
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="FTP·Samba·NFS에서 실제로 적용된 설정과 익명 또는 게스트 접근을 확인하세요."
    command_result=""

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        count_unix_share_settings "$file" "vsftpd 익명 허용 선언" '^anonymous_enable[[:space:]]*=[[:space:]]*yes[[:space:]]*$'
    done
    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        count_unix_share_settings "$file" "ProFTPD Anonymous 블록" '^<anonymous([[:space:]]|>)'
    done
    file="$etc/pure-ftpd/conf/NoAnonymous"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(command_exec awk 'NF { print NR ":" ($0 ~ /^[01]$/ ? $0 : "?") }' "$file" 2>/dev/null) &&
           [[ "$result" =~ ^[0-9]+:[01]$ ]]; then
            command_result+="- Pure-FTPd NoAnonymous: ${result#*:} ($file ${result%%:*}행)"$'\n'
        else
            command_result+="- Pure-FTPd NoAnonymous: 확인 불가"$'\n'
        fi
    fi
    count_unix_share_settings "$etc/inetd.conf" "inetd FTP 등록" '^ftp(/tcp6?)?[[:space:]]'
    count_unix_share_settings "$etc/passwd" "로컬 ftp 계정" '^ftp:'
    count_unix_share_settings "$etc/passwd" "로컬 anonymous 계정" '^anonymous:'
    for file in "$etc/ftpusers" "$etc/ftpd/ftpusers"; do
        count_unix_share_settings "$file" "ftpusers의 ftp·anonymous 거부 항목" '^(ftp|anonymous)[[:space:]]*$'
    done

    for file in "$etc/samba/smb.conf" "$etc/smb.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C testparm -s "$file" 2>/dev/null | awk -F= '
            /^[[:space:]]*\[[^]]+\]/ { sections++; section=substr($0,1,index($0,"]")) }
            {
                key=tolower($1)
                val=tolower($2)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                if ((key == "guest ok" || key == "public") && val ~ /^(yes|true|1)$/) guest++
                else if (key == "guest only" && val ~ /^(yes|true|1)$/) only++
                else if (key == "map to guest" && val != "" && val != "never") mapping++
                else next
                print "  -", section, key
            }
            END { if (!sections) exit 1; printf "%d %d %d", guest, only, mapping }
        '); then
            read -r guest only mapping <<< "${result##*$'\n'}"
            command_result+="- Samba testparm ($file)"$'\n'
            if [[ "$result" == *$'\n'* ]]; then command_result+="${result%$'\n'*}"$'\n'; fi
            command_result+="- Samba 게스트 허용: ${guest}건"$'\n'
            command_result+="- 게스트 전용: ${only}건"$'\n'
            command_result+="- 게스트 매핑: ${mapping}건"$'\n'
        else
            if command -v testparm >/dev/null 2>&1; then
                command_result+="- Samba 설정: testparm 조회 불가"$'\n'
            else
                command_result+="- testparm: 명령 없음"$'\n'
            fi
        fi
        count_unix_share_settings "$file" "Samba 게스트 허용 원문 선언" '^(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)[[:space:]]*$'
    done
    if [[ ! -e "$etc/samba/smb.conf" && ! -L "$etc/samba/smb.conf" &&
          ! -e "$etc/smb.conf" && ! -L "$etc/smb.conf" ]]; then
        command_result+="- Samba 설정: 기본 경로에 파일 없음"$'\n'
    fi

    if result=$(count_unix_daemons 'vsftpd|proftpd|pure-ftpd|ftpd|in[.]ftpd|smbd'); then
        command_result+="- 실행 중인 FTP·Samba 데몬: ${result}개"$'\n'
    else
        command_result+="- FTP·Samba 데몬: 조회 불가"$'\n'
    fi

    case "$platform" in
        AIX)
            count_unix_share_settings "$etc/exports" "NFS 내보내기 설정" '.'
            if result=$(command_exec LC_ALL=C exportfs 2>/dev/null | awk 'NF { count++ } END { print count+0 }'); then
                command_result+="- NFS 실행 목록: ${result}건"$'\n'
            else
                command_result+="- NFS 실행 목록: 조회 불가"$'\n'
            fi
            ;;
        HP-UX)
            count_unix_share_settings "$etc/exports" "NFS 내보내기 설정" '.'
            count_unix_share_settings "$etc/xtab" "NFS 실행 목록" '.'
            ;;
        Solaris)
            count_unix_share_settings "$etc/dfs/dfstab" "NFS 내보내기 설정" '^share([[:space:]]|$)'
            if result=$(command_exec LC_ALL=C share -F nfs 2>/dev/null | awk 'NF { count++ } END { print count+0 }'); then
                command_result+="- NFS 실행 목록: ${result}건"$'\n'
            else
                if command -v share >/dev/null 2>&1; then
                    command_result+="- NFS 실행 목록: 조회 불가"$'\n'
                else
                    command_result+="- share: 명령 없음"$'\n'
                fi
            fi
            if result=$(command_exec LC_ALL=C inetadm 2>/dev/null | awk '
                $1 == "ENABLED" && $2 == "STATE" && $3 == "FMRI" { header=1 }
                $1 == "enabled" && $3 ~ /^svc:\/network\/ftp(:|$)/ { count++ }
                END { if (!header) exit 1; print count+0 }
            '); then
                command_result+="- Solaris SMF FTP 활성 등록: ${result}건"$'\n'
            else
                if command -v inetadm >/dev/null 2>&1; then
                    command_result+="- Solaris SMF FTP: 조회 불가"$'\n'
                else
                    command_result+="- inetadm: 명령 없음"$'\n'
                fi
            fi
            ;;
    esac
}




ITEM_ID="U-35"
ITEM_NAME="공유 서비스에 대한 익명 접근 제한 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="공유 서비스의 익명 접근을 제한하여 중요 정보의 노출을 방지하기 위함"
GUIDELINE_THREAT="공유 서비스의 익명 접근을 허용할 경우, 비인가자의 무단 접근으로 인한 중요 정보 탈취 또는 변조, 악성 코드 유포 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="공유 서비스에 대해 익명 접근을 제한한 경우"
GUIDELINE_CRITERIA_BAD="공유 서비스에 대해 익명 접근을 허용한 경우"
GUIDELINE_REMEDIATION="공유 서비스의 익명 접근 제한 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    local status inspection_summary command_result command_executed
    audit_unix_share_access Solaris /etc
    local service_state="" service_evidence="" service_query="" kind all_stopped=true
    command_result="${command_result%$'\n'}"
    for kind in ftp samba nfs; do
        read_unix_service_state Solaris "$kind" /etc
        command_result+=$'\n'"$service_evidence"
        [[ "$service_state" == stopped ]] || all_stopped=false
    done
    if [[ "$all_stopped" == true ]]; then
        diagnosis_result="N/A"
        status="N/A"
        inspection_summary="FTP·Samba·NFS 서비스가 모두 실행 중이 아니고 동작하는 온디맨드 기동 설정도 없어 해당 없음입니다(남은 설정은 참고)."
    fi

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_anonymous /etc
        unix_ref_file anon /etc/dfs/dfstab "anon 매핑"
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
