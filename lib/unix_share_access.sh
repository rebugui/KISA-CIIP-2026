#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

count_unix_share_settings() {
    local file="$1" label="$2" pattern="$3" result
    [[ -e "$file" || -L "$file" ]] || return 0
    if [[ -f "$file" ]] && result=$(LC_ALL=C awk -v pattern="$pattern" '
        {
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+#.*/, "")
            line=tolower($0)
        }
        line !~ /^[#;]/ && line ~ pattern { count++ }
        END { print count+0 }
    ' "$file" 2>/dev/null); then
        command_result+="${label} ${result}건"$'\n'
    else
        command_result+="${label} 조회 불가"$'\n'
    fi
}

audit_unix_share_access() {
    local platform="$1" etc="$2" file result
    local guest only mapping
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="FTP·Samba·NFS에서 실제로 적용된 설정과 익명 또는 게스트 접근을 확인하세요."
    command_result=""
    command_executed="FTP·Samba·NFS 설정과 서비스 목록 읽기 전용 조회"

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        count_unix_share_settings "$file" "vsftpd 익명 허용 선언" '^anonymous_enable[[:space:]]*=[[:space:]]*yes[[:space:]]*$'
    done
    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        count_unix_share_settings "$file" "ProFTPD Anonymous 블록" '^<anonymous([[:space:]]|>)'
    done
    file="$etc/pure-ftpd/conf/NoAnonymous"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(awk 'NF { print $0 }' "$file" 2>/dev/null) &&
           [[ "$result" == 0 || "$result" == 1 ]]; then
            command_result+="Pure-FTPd NoAnonymous=${result}"$'\n'
        else
            command_result+="Pure-FTPd NoAnonymous 확인 불가"$'\n'
        fi
    fi
    count_unix_share_settings "$etc/inetd.conf" "inetd FTP 등록" '^ftp(/tcp6?)?[[:space:]]'
    count_unix_share_settings "$etc/passwd" "로컬 ftp 계정" '^ftp:'
    for file in "$etc/ftpusers" "$etc/ftpd/ftpusers"; do
        count_unix_share_settings "$file" "ftpusers의 ftp·anonymous 거부 항목" '^(ftp|anonymous)[[:space:]]*$'
    done

    for file in "$etc/samba/smb.conf" "$etc/smb.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C testparm -s "$file" 2>/dev/null | awk -F= '
            /^[[:space:]]*\[[^]]+\]/ { sections++ }
            {
                key=tolower($1)
                val=tolower($2)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", val)
                if ((key == "guest ok" || key == "public") && val ~ /^(yes|true|1)$/) guest++
                if (key == "guest only" && val ~ /^(yes|true|1)$/) only++
                if (key == "map to guest" && val != "" && val != "never") mapping++
            }
            END { if (!sections) exit 1; printf "%d %d %d", guest, only, mapping }
        '); then
            read -r guest only mapping <<< "$result"
            command_result+="Samba 게스트 허용 ${guest}건, 게스트 전용 ${only}건, 게스트 매핑 ${mapping}건"$'\n'
        else
            command_result+="Samba 설정의 testparm 조회 불가"$'\n'
            count_unix_share_settings "$file" "Samba 게스트 허용 원문 선언" '^(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)[[:space:]]*$'
        fi
    done
    if [[ ! -e "$etc/samba/smb.conf" && ! -L "$etc/samba/smb.conf" &&
          ! -e "$etc/smb.conf" && ! -L "$etc/smb.conf" ]]; then
        command_result+="기본 경로에서 Samba 설정 확인 불가"$'\n'
    fi

    if result=$(count_unix_daemons 'vsftpd|proftpd|pure-ftpd|ftpd|in[.]ftpd|smbd'); then
        command_result+="실행 중인 FTP·Samba 데몬 ${result}개"$'\n'
    else
        command_result+="FTP·Samba 데몬 조회 불가"$'\n'
    fi

    case "$platform" in
        AIX)
            count_unix_share_settings "$etc/exports" "NFS 내보내기 설정" '.'
            if result=$(LC_ALL=C exportfs 2>/dev/null | awk 'NF { count++ } END { print count+0 }'); then
                command_result+="NFS 실행 목록 ${result}건"$'\n'
            else
                command_result+="NFS 실행 목록 조회 불가"$'\n'
            fi
            ;;
        HP-UX)
            count_unix_share_settings "$etc/exports" "NFS 내보내기 설정" '.'
            count_unix_share_settings "$etc/xtab" "NFS 실행 목록" '.'
            ;;
        Solaris)
            count_unix_share_settings "$etc/dfs/dfstab" "NFS 내보내기 설정" '^share([[:space:]]|$)'
            if result=$(LC_ALL=C share -F nfs 2>/dev/null | awk 'NF { count++ } END { print count+0 }'); then
                command_result+="NFS 실행 목록 ${result}건"$'\n'
            else
                command_result+="NFS 실행 목록 조회 불가"$'\n'
            fi
            if result=$(LC_ALL=C inetadm 2>/dev/null | awk '
                $1 == "ENABLED" && $2 == "STATE" && $3 == "FMRI" { header=1 }
                $1 == "enabled" && $3 ~ /^svc:\/network\/ftp(:|$)/ { count++ }
                END { if (!header) exit 1; print count+0 }
            '); then
                command_result+="Solaris SMF FTP 활성 등록 ${result}건"$'\n'
            else
                command_result+="Solaris SMF FTP 조회 불가"$'\n'
            fi
            ;;
    esac
}
