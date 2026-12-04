#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_file_permissions.sh"
source "$(dirname "${BASH_SOURCE[0]}")/unix_access_control_evidence.sh"

read_unix_vsftpd_userlist() {
    LC_ALL=C awk -v default_file="$2" '
        /^[[:space:]]*userlist_(enable|deny|file)[[:space:]]*=/ {
            key=$0
            sub(/=.*/, "", key)
            gsub(/[[:space:]]/, "", key)
            value=$0
            sub(/^[^=]*=[[:space:]]*/, "", value)
            sub(/[[:space:]]+$/, "", value)
            if ((key in settings && settings[key] != value) ||
                (key != "userlist_file" && value !~ /^(YES|NO)$/)) invalid[key]=1
            settings[key]=value
        }
        END {
            if (invalid["userlist_enable"]) print "unknown -"
            else if (settings["userlist_enable"] != "YES") print "disabled -"
            else if (invalid["userlist_deny"] || invalid["userlist_file"]) print "unknown -"
            else {
                mode=(settings["userlist_deny"] == "NO" ? "allow" : "deny")
                file=("userlist_file" in settings ? settings["userlist_file"] : default_file)
                print "enabled", mode, file
            }
        }
    ' "$1" 2>/dev/null
}

record_unix_ftp_access_list() {
    local file="$1" label="$2" entries metadata file_status
    if [[ -f "$file" ]] && entries=$(LC_ALL=C awk '
        /^[[:space:]]*#/ || !NF { next }
        { count++ }
        END { print count+0 }
    ' "$file" 2>/dev/null) &&
       metadata=$(read_unix_file_metadata "$file") &&
       [[ "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
        file_status="소유권·0640 기준 충족"
        if [[ "${BASH_REMATCH[2]}" != 0 ]] || (( (8#${BASH_REMATCH[1]} & ~0640) != 0 )); then
            file_status="소유권·0640 기준 미충족"
        elif ! unix_file_has_standard_access "$file" "$(unix_access_ls_flags)"; then
            file_status="확장 권한 또는 조회 상태 추가 확인 필요"
        fi
        command_result+="${label}: 항목 ${entries}건, ${file_status}"$'\n'
    else
        command_result+="${label}: 목록 또는 메타데이터 조회 불가"$'\n'
    fi
}

audit_unix_ftp_access() {
    local platform="$1" etc="$2" file result enabled mode list label host_allow host_deny user_rules
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 FTP 수신 서비스에 적용된 정책을 승인된 원본 IP·호스트 목록과 대조하세요."
    command_executed="FTP 로그인 정책·TCP Wrappers 설정·제품별 활성 방화벽을 읽기 전용으로 조회"
    command_result=""

    for file in "$etc/ftpusers" "$etc/ftpd/ftpusers" "$etc/inet/ftpusers"                 "$etc/ftpdusers" "$etc/vsftpd.ftpusers" "$etc/vsftpd/ftpusers"; do
        [[ -e "$file" || -L "$file" ]] || continue
        record_unix_ftp_access_list "$file" "FTP 계정 차단 파일"
    done

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(read_unix_vsftpd_userlist "$file" "$etc/vsftpd.user_list"); then
            IFS=' ' read -r enabled mode list <<< "$result"
            if [[ "$enabled" == disabled ]]; then
                command_result+="vsftpd 사용자 목록 비활성"$'\n'
            elif [[ "$enabled" == enabled && "$list" == /* ]]; then
                label="차단 목록"
                [[ "$mode" != allow ]] || label="허용 목록"
                record_unix_ftp_access_list "$list" "vsftpd ${label}"
            else
                command_result+="vsftpd 사용자 목록 설정 확인 필요"$'\n'
            fi
        else
            command_result+="vsftpd 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            { sub(/[[:space:]]*#.*/, ""); directive=tolower($1) }
            directive == "<limit" {
                login=(tolower($0) ~ /[[:space:]]login([[:space:]]|>)/)
                next
            }
            directive == "</limit>" { login=0; next }
            login && ((directive == "allow" && tolower($2) == "from") || directive == "allowall") { allowed++ }
            login && ((directive == "deny" && tolower($2) == "from") || directive == "denyall") { denied++ }
            login && directive ~ /^(allow|deny)(user|group)$/ { accounts++ }
            END { print allowed+0, denied+0, accounts+0 }
        ' "$file" 2>/dev/null); then
            read -r host_allow host_deny user_rules <<< "$result"
            command_result+="ProFTPD LOGIN 호스트 허용 ${host_allow}건, 호스트 거부 ${host_deny}건, 계정·그룹 규칙 ${user_rules}건"$'\n'
        else
            command_result+="ProFTPD 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/hosts.allow" "$etc/hosts.deny"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk -F: '
            /^[[:space:]]*#/ { next }
            tolower($1) ~ /(^|[[:space:],])(vsftpd|proftpd|pure-ftpd|ftpd|in[.]ftpd|all)([[:space:],]|$)/ { count++ }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            command_result+="${file##*/} FTP 관련 규칙 후보 ${result}건"$'\n'
        else
            command_result+="TCP Wrappers 설정 조회 불가"$'\n'
        fi
    done

    if [[ "$platform" == AIX && -f "$etc/ftpaccess.ctl" ]] &&
       result=$(LC_ALL=C awk '
           tolower($0) ~ /^[[:space:]]*(allow|deny)[[:space:]]*:/ { count++ }
           END { print count+0 }
       ' "$etc/ftpaccess.ctl" 2>/dev/null); then
        command_result+="AIX ftpd 호스트 제어 선언 ${result}건"$'\n'
    fi
    record_unix_native_filter_evidence "$platform"
    command_result="${command_result%$'\n'}"
}
