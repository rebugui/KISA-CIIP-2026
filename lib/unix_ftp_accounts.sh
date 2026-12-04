#!/bin/bash

audit_unix_ftp_accounts() {
    local etc="$1" file result configured="" checked violations uncertain
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 FTP 서비스 계정과 로컬 또는 디렉터리 서비스의 로그인 셸을 확인하세요."
    command_executed="로컬 계정 목록과 vsftpd·ProFTPD의 서비스 계정 매핑 조회"
    command_result="로컬 계정 목록 조회 불가"

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            /^[[:space:]]*(ftp_username|guest_username|anonymous_enable|guest_enable)[[:space:]]*=/ {
                key=$0
                sub(/=.*/, "", key)
                gsub(/[[:space:]]/, "", key)
                value=$0
                sub(/^[^=]*=[[:space:]]*/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (key ~ /_enable$/ && value !~ /^(YES|NO)$/) value="?"
                if (key ~ /_username$/ && value !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) value="?"
                if (key in settings && settings[key] != value) value="?"
                settings[key]=value
            }
            END {
                if ("ftp_username" in settings) print settings["ftp_username"]
                else if (settings["anonymous_enable"] == "YES") print "ftp"
                if (settings["anonymous_enable"] == "?" || settings["guest_enable"] == "?") print "?"
                if (settings["guest_enable"] == "YES")
                    print ("guest_username" in settings ? settings["guest_username"] : "ftp")
            }
        ' "$file" 2>/dev/null); then
            configured+="${result//$'\n'/,},"
        else
            configured+="?,"
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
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
            configured+="${result//$'\n'/,},"
        else
            configured+="?,"
        fi
    done

    if [[ -f "$etc/passwd" ]] && result=$(LC_ALL=C awk -F: -v configured="$configured" '
        BEGIN {
            candidates["ftp"]=0
            candidates["anonymous"]=0
            count=split(configured, accounts, ",")
            for (i=1; i<=count; i++) {
                if (accounts[i] == "?") unknown++
                else if (accounts[i] != "") candidates[accounts[i]]=1
            }
        }
        $1 in candidates {
            rows[$1]++
            if (NF != 7 || $3 !~ /^[0-9]+$/) invalid[$1]=1
            else shells[$1]=$7
        }
        END {
            for (name in candidates) {
                if (rows[name] > 1 || invalid[name] || (!rows[name] && candidates[name])) unknown++
                else if (rows[name]) {
                    checked++
                    if (shells[name] !~ /^\/(bin|sbin|usr\/bin|usr\/sbin)\/(false|nologin)$/) violations++
                }
            }
            print checked+0, violations+0, unknown+0
        }
    ' "$etc/passwd" 2>/dev/null); then
        read -r checked violations uncertain <<< "$result"
        command_result="확인한 로컬 FTP 계정 ${checked}개, 제한 셸 미설정 ${violations}개, 추가 확인 ${uncertain}건"
        if (( violations > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 FTP 계정에 로그인 차단 셸이 설정되어 있지 않습니다."
        elif (( checked > 0 && uncertain == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 로컬 FTP 계정에 로그인 차단 셸이 설정되어 있습니다."
        fi
    fi
}
