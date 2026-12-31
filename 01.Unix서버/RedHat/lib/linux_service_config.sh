#!/bin/bash

# 실행 중인 표준 제품 하나가 쓰는 설정만 판정에 쓴다.
# 다른 제품이 함께 실행 중이거나 설정 경로·형식이 확실하지 않으면 빈 값을 남겨 수동진단을 유지한다.

# 실행 중인 vsftpd의 설정 파일과 설정 행을 vsftpd_config, vsftpd_settings에 넣는다.
linux_vsftpd_config() {
    local default_config="$1" file name arg path matched="" first
    vsftpd_config="" vsftpd_settings=""
    (( EUID == 0 )) || return 0
    for file in /proc/[0-9]*/comm; do
        if ! { read -r name <"$file"; } 2>/dev/null; then
            [[ ! -d "${file%/comm}" ]] || return 0
            continue
        fi
        case "$name" in
            vsftpd) ;;
            ftpd|in.ftpd|proftpd|pure-ftpd*|wu-ftpd|inetd|openbsd-inetd|inetutils-inetd|xinetd) return 0 ;;
            *) continue ;;
        esac
        [[ "${file%comm}exe" -ef /usr/sbin/vsftpd && -r "${file%comm}cmdline" ]] || return 0
        command_read -0 "${file%comm}cmdline"
        path="" first=1
        while IFS= read -r -d '' arg; do
            if (( first )); then first=0; continue; fi
            [[ "$arg" == /* && -z "$path" ]] || return 0
            path=$arg
        done <"${file%comm}cmdline"
        (( first == 0 )) || return 0
        path="${path:-$default_config}"
        [[ -z "$matched" || "$matched" == "$path" ]] || return 0
        matched=$path
    done
    [[ -n "$matched" && -f "$matched" ]] || return 0
    vsftpd_settings=$(command_exec LC_ALL=C awk '
        { sub(/\r$/, ""); sub(/^[[:space:]]+/, "") }
        /^(#|$)/ { next }
        !/^[a-z0-9_]+=/ { exit 1 }
        { print }
    ' "$matched" 2>/dev/null) || return 0
    vsftpd_config=$matched
}

# 같은 설정이 여러 번 있으면 마지막 값이 적용된다. 빈 문자열 값은 미설정과 같다.
linux_vsftpd_value() {
    awk -v key="$1" '
        index($0, key "=") == 1 { value=substr($0, length(key)+2) }
        END { print value }
    ' <<< "$vsftpd_settings"
}

linux_vsftpd_bool() {
    local value
    value=$(linux_vsftpd_value "$1")
    value="${value%"${value##*[![:space:]]}"}"
    case "${value:-$2}" in
        [Yy][Ee][Ss]|[Tt][Rr][Uu][Ee]|1) echo YES ;;
        [Nn][Oo]|[Ff][Aa][Ll][Ss][Ee]|0) echo NO ;;
        *) echo unknown ;;
    esac
}

# U-53: 제품명과 기본 배너는 취약, 숫자·운영체제·호스트 이름처럼 해석이 필요한 문구는 수동진단이다.
judge_vsftpd_banner() {
    local vsftpd_config vsftpd_settings file text="" origin="" display host
    linux_vsftpd_config "$1"
    [[ -n "$vsftpd_config" ]] || return 0
    command_result+=$'\n'"- 실행 중인 vsftpd의 설정 파일: $vsftpd_config"
    file=$(linux_vsftpd_value banner_file)
    if [[ -n "$file" ]]; then
        [[ "$file" == /* && -f "$file" ]] || return 0
        text=$(command_exec cat "$file" 2>/dev/null) || return 0
        origin="$file"
    fi
    if [[ -z "$text" ]]; then
        text=$(linux_vsftpd_value ftpd_banner)
        origin="$vsftpd_config의 ftpd_banner"
    fi
    if [[ -z "$text" ]]; then
        text=$(command_exec LC_ALL=C grep -aom1 '(vsFTPd [0-9][0-9.]*)' /usr/sbin/vsftpd 2>/dev/null) || {
            command_result+=$'\n'"- 배너 설정 없음 (제품 기본 문구 사용, 기본 문구는 확인하지 못함)"
            return 0
        }
        text="${text%%$'\n'*}"
        origin="배너 설정 없음, 제품 기본 문구"
    fi
    ciip_display_name display "$text"
    command_result+=$'\n'"- 적용 배너 ($origin): $display"
    host=$(command_exec uname -n 2>/dev/null) || host=""
    if LC_ALL=C grep -qiE 'vsftpd|proftpd|pure-?ftpd|wu-?ftpd' <<< "$text"; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="FTP 접속 배너에 제품 이름이나 버전이 노출됩니다. 제품 정보가 없는 문구로 바꾸세요."
    elif [[ -n "$host" ]] && ! LC_ALL=C grep -qiF -- "$host" <<< "$text" &&
         ! LC_ALL=C grep -qiE '[0-9]|linux|unix|ubuntu|debian|cent ?os|red ?hat|rocky|alma|fedora|suse|oracle' <<< "$text"; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 vsftpd의 접속 배너에 제품명·버전·시스템 정보가 없습니다."
    fi
}

# U-54: 평문 로그인과 데이터 전송이 모두 막힌 경우만 양호다.
judge_vsftpd_tls() {
    local vsftpd_config vsftpd_settings tls anonymous local_login address
    linux_vsftpd_config "$1"
    [[ -n "$vsftpd_config" ]] || return 0
    tls=$(linux_vsftpd_bool ssl_enable NO)
    anonymous=$(linux_vsftpd_bool anonymous_enable YES)
    local_login=$(linux_vsftpd_bool local_enable NO)
    command_result+=$'\n'"- 실행 중인 vsftpd의 설정 파일: $vsftpd_config (ssl_enable 적용값: ${tls/unknown/확인 불가})"
    # 같은 서버의 TLS 중계 프로그램을 거칠 수 있는 구성은 설정만으로 정하지 않는다.
    address="$(linux_vsftpd_value listen_address)$(linux_vsftpd_value listen_address6)"
    [[ "$address" != 127.* && "$address" != *::1 ]] || return 0
    if [[ "$tls" == NO ]]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="암호화하지 않는 FTP 서비스(vsftpd)가 실행 중입니다. 서비스를 중지하거나 SFTP·FTPS를 사용하세요."
    elif [[ "$tls" == YES && "$anonymous" != unknown && "$local_login" != unknown ]] &&
         [[ "$local_login" == NO || "$(linux_vsftpd_bool force_local_logins_ssl YES)$(linux_vsftpd_bool force_local_data_ssl YES)" == YESYES ]] &&
         [[ "$anonymous" == NO || "$(linux_vsftpd_bool allow_anon_ssl NO)$(linux_vsftpd_bool force_anon_logins_ssl NO)$(linux_vsftpd_bool force_anon_data_ssl NO)" == YESYESYES ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 vsftpd가 로그인과 데이터 전송에 암호화를 강제합니다."
    fi
}

# U-35: 실행 중인 NFS의 exports에 anonuid·anongid가 있으면 open, 익명 관련 옵션이 전혀 없으면 closed, 나머지는 unknown이다.
linux_nfs_anonymous() {
    local file name output rows="" exports=0 found=0 doubt=0
    nfs_anonymous=unknown
    (( EUID == 0 )) || return 0
    for file in /proc/[0-9]*/comm; do
        { read -r name <"$file"; } 2>/dev/null || continue
        case "$name" in ganesha.nfsd|unfsd) return 0 ;; esac
    done
    for file in /etc/exports /etc/exports.d/*.exports; do
        [[ -e "$file" || -L "$file" ]] || continue
        # 옵션이 있는 행 번호와 종류를 읽는다. 백슬래시로 이어진 행은 한 행으로 본다.
        if [[ ! -f "$file" ]] || ! output=$(command_exec LC_ALL=C awk '
            function flush(   text, open, close_) {
                text=line; line=""
                sub(/^[[:space:]]+/, "", text)
                if (text ~ /^"/) { if (!sub(/^"[^"]*"/, "", text)) { print "doubt " start " 따옴표"; return } }
                else sub(/^[^[:space:]]+/, "", text)
                open=gsub(/[(]/, "(", text); close_=gsub(/[)]/, ")", text)
                print "row " start
                if (text ~ /(^|[[:space:],(-])anon(uid|gid)[[:space:]]*=/) print "open " start " anonuid 또는 anongid"
                else if (text ~ /(^|[[:space:],(-])all_squash([[:space:],)]|$)/) print "doubt " start " all_squash"
                else if (text ~ /(^|[[:space:],(-])sec[[:space:]]*=[[:space:]]*([^[:space:],)]*:)?(none|null)([[:space:],:)]|$)/) print "doubt " start " sec=none"
                else if (open != close_) print "doubt " start " 괄호"
            }
            {
                sub(/\r$/, "")
                # 따옴표 밖에서 낱말을 시작하는 #부터 그 줄 끝까지가 주석이다.
                quoted=0
                for (i=1; i <= length($0); i++) {
                    if (substr($0, i, 1) == "\"") quoted=!quoted
                    else if (!quoted && substr($0, i, 1) == "#" && (i == 1 || substr($0, i-1, 1) ~ /[[:space:])]/)) { $0=substr($0, 1, i-1); break }
                }
                if (line == "") { if ($0 ~ /^[[:space:]]*(#|$)/) next; start=FNR }
                if (sub(/\\$/, "")) { line=line $0 " "; next }
                line=line $0
                flush()
            }
            END { if (line != "") flush() }
        ' "$file" 2>/dev/null); then
            doubt=$((doubt + 1))
            rows+=$'\n'"  - $file: 확인 불가 (조회 실패)"
            continue
        fi
        while read -r name output; do
            case "$name" in
                row) exports=$((exports + 1)) ;;
                open) found=$((found + 1)); rows+=$'\n'"  - $file:${output%% *} (${output#* })" ;;
                doubt) doubt=$((doubt + 1)); rows+=$'\n'"  - $file:${output%% *} (${output#* } 확인 필요)" ;;
            esac
        done <<< "$output"
    done
    # 설정 파일에 없이 공유했거나 다시 불러오지 않은 설정은 현재 공유 목록에만 남는다.
    file=/var/lib/nfs/etab
    if (( ! found )) && [[ -e "$file" ]]; then
        command_exec LC_ALL=C awk '
            /[(,]all_squash[,)]/ || /[(,]sec=([^,)]*:)?(none|null)[,:)]/ { bad=1 }
            { text=$0; while (match(text, /anon(uid|gid)=-?[0-9]+/)) {
                value=substr(text, RSTART+8, RLENGTH-8); if (value != 65534 && value != -2) bad=1
                text=substr(text, RSTART+RLENGTH) } }
            END { exit bad }
        ' "$file" 2>/dev/null || { doubt=$((doubt + 1)); rows+=$'\n'"  - $file: 익명 옵션이 있거나 조회 실패 (현재 공유 목록 확인 필요)"; }
    fi
    command_result=${command_result/ (익명 접근 허용 여부는 확인하지 않음)/}
    command_result+=$'\n'"- NFS 공유의 익명 옵션(anonuid·anongid): ${found}건 (공유 ${exports}행, 추가 확인 ${doubt}건)$rows"
    if (( found )); then nfs_anonymous=open
    elif (( exports && ! doubt )); then nfs_anonymous=closed
    fi
}

# U-35: 막는 설정이 없는 guest ok=yes 공유가 있으면 open이다. 인수 $1은 testparm이 정리한 설정이고 없으면 smb.conf를 직접 읽는다.
linux_samba_anonymous() {
    local config="$1" normalized=1 file name arg first found=0 output opened=0 doubt=0 rows="" folder=/var/lib/samba/usershares display
    samba_anonymous=unknown
    (( EUID == 0 )) || return 0
    for file in /proc/[0-9]*/comm; do
        { read -r name <"$file"; } 2>/dev/null || continue
        [[ "$name" != samba ]] || return 0
        [[ "$name" == smbd ]] || continue
        [[ "${file%comm}exe" -ef /usr/sbin/smbd ]] || return 0
        command_read -0 "${file%comm}cmdline"
        first=1
        while IFS= read -r -d '' arg; do
            if (( first )); then
                first=0
                [[ "$arg" != "smbd: "* ]] || break
                found=1
                continue
            fi
            case "$arg" in
                ""|-D|-F|-S|-d[0-9]*|--daemon|--foreground|--no-process-group|--log-stdout|--debug-stdout|--debuglevel=*) ;;
                *) return 0 ;;
            esac
        done 2>/dev/null <"${file%comm}cmdline" || return 0
    done
    (( found )) && [[ -f /etc/samba/smb.conf ]] || return 0
    if [[ -z "$config" ]]; then
        # 설정 검증이 실패했으면 smbd가 읽은 내용을 알 수 없다.
        ! command -v testparm >/dev/null 2>&1 || return 0
        normalized=0
        config=$(command_exec cat /etc/samba/smb.conf 2>/dev/null) || return 0
    fi
    output=$(awk -v normalized="$normalized" '
        function yes(s) { return tolower(s) ~ /^(yes|true|1|on)$/ }
        function no(s) { return tolower(s) ~ /^(no|false|0|off)$/ }
        function loopback(s,    n, i, name, seen) {
            n=split(tolower(s), name, /[,[:space:]]+/)
            for (i=1; i<=n; i++) if (name[i] != "") {
                gsub(/"/, "", name[i]); sub(/;.*/, "", name[i])
                if (name[i] !~ /^(lo[0-9]*[*]?|localhost|127[.][0-9.]+(\/[0-9.]+)?|::1(\/128)?)$/) return 0
                seen=1
            }
            return seen
        }
        function handle(text,   key, value, i) {
            sub(/^[[:space:]]+/, "", text); sub(/[[:space:]]+$/, "", text)
            if (text == "" || text ~ /^[#;]/) return
            if (text ~ /^\[.*\]$/) {
                section=substr(text, 2, length(text)-2); key=tolower(section)
                if (key != "global" && !(key in seen)) { seen[key]=1; share[++total]=key; label[key]=section }
                section=key; return
            }
            i=index(text, "="); if (!i) { print "doubt 해석하지 못한 행"; return }
            key=tolower(substr(text, 1, i-1)); gsub(/[[:space:]]/, "", key)
            value=substr(text, i+1); sub(/^[[:space:]]+/, "", value); gsub(/^"|"$/, "", value)
            if (key == "public") key="guestok"
            if (key ~ /^(allowhosts|denyhosts)$/) key=(key == "allowhosts" ? "hostsallow" : "hostsdeny")
            if (key == "serversmbencrypt") key="smbencrypt"
            if (section == "") section="global"
            set[section, key]=value; has[section, key]=1
            if (key == "include" && (!normalized || value ~ /%/)) print "doubt include"
            if (key ~ /^(configfile|copy)$/ && !normalized || key == "configfile") print "doubt " key
            if (key == "registryshares" && yes(value) || key == "configbackend" && tolower(value) != "file") print "doubt registry"
            if (key == "usersharepath") print "folder " value
        }
        function get(name, key) { return ((name, key) in has) ? set[name, key] : set["global", key] }
        { sub(/\r$/, ""); if ($0 !~ /^[[:space:]]*[#;]/ && sub(/\\$/, "")) { line=line $0; next } handle(line $0); line="" }
        END {
            if (line != "") handle(line)
            for (i=1; i<=total; i++) {
                name=share[i]; value=get(name, "guestok")
                if (value == "" || no(value)) continue
                if (!yes(value)) { print "doubt guest ok 값 [" label[name] "]"; continue }
                block=""
                if (get(name, "validusers") != "" || get(name, "invalidusers") != "") block="valid users·invalid users"
                else if (get(name, "hostsallow") != "" || get(name, "hostsdeny") != "") block="hosts allow·hosts deny"
                else if (no(get(name, "available"))) block="available = no"
                else if (get("global", "restrictanonymous") !~ /^0?$/) block="restrict anonymous"
                else if (yes(get("global", "bindinterfacesonly")) && loopback(get("global", "interfaces"))) block="bind interfaces only"
                else if (tolower(get(name, "smbencrypt")) ~ /^(required|mandatory|force|forced|yes|enforced)$/) block="smb encrypt"
                else if (tolower(get("global", "serversigning")) ~ /^(required|mandatory|force|forced|enforced)$/) block="server signing"
                print (block == "" ? "open guest ok = yes [" label[name] "]" : "doubt guest ok = yes [" label[name] "], " block)
            }
            if (!total) print "doubt 공유 없음"
        }
    ' <<< "$config") || return 0
    while read -r name arg; do
        case "$name" in
            open) opened=$((opened + 1)) ;;
            doubt) doubt=$((doubt + 1)); arg+=" (확인 필요)" ;;
            folder) folder=$arg; continue ;;
            *) continue ;;
        esac
        ciip_display_name display "$arg"
        rows+=$'\n'"  - $display"
    done <<< "$output"
    # 일반 사용자가 net usershare로 만든 공유는 smb.conf에 나오지 않는다.
    if [[ "$folder" == /* && -e "$folder" ]]; then
        first=0
        [[ -d "$folder" && -r "$folder" && -x "$folder" ]] &&
            command_exec grep -rqi '^guest_ok=y' "$folder" 2>/dev/null || first=$?
        if [[ ! -r "$folder" || ! -x "$folder" ]] || (( first != 1 )); then
            doubt=$((doubt + 1)); ciip_display_name display "$folder"
            rows+=$'\n'"  - $display: 게스트 허용 사용자 공유가 있거나 조회 실패 (확인 필요)"
        fi
    fi
    command_result+=$'\n'"- 실행 중인 Samba의 게스트 허용 공유: ${opened}개 (추가 확인 ${doubt}건)$rows"
    if (( opened )); then samba_anonymous=open
    elif (( ! doubt )); then samba_anonymous=closed
    fi
}

# U-35: 하나라도 익명 접근을 허용하면 취약, 실행 중인 제품이 모두 허용하지 않으면 양호다. $2~$4는 ftp·samba·nfs의 상태다.
judge_share_anonymous() {
    local samba_anonymous="$3" nfs_anonymous="$4" others=unknown opened=""
    [[ "$3" != running ]] || linux_samba_anonymous "$5"
    [[ "$4" != running ]] || linux_nfs_anonymous
    if [[ "$samba_anonymous$nfs_anonymous" == stoppedstopped ]]; then others=true
    elif [[ "$samba_anonymous $nfs_anonymous" =~ ^(stopped|closed)\ (stopped|closed)$ ]]; then others=closed
    fi
    [[ "$2" == stopped ]] || judge_vsftpd_anonymous "$1" "$others"
    [[ "$diagnosis_result" != VULNERABLE ]] || opened="FTP(anonymous_enable)"
    [[ "$samba_anonymous" != open ]] || opened+="${opened:+, }Samba(guest ok)"
    [[ "$nfs_anonymous" != open ]] || opened+="${opened:+, }NFS(anonuid·anongid)"
    if [[ "$samba_anonymous$nfs_anonymous" == *open* ]]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="실행 중인 공유 서비스가 익명 접근을 허용합니다: $opened. 해당 설정을 제거하세요."
    elif [[ "$2" == stopped && "$others" == closed ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 공유 서비스의 설정에 익명 접근을 허용하는 옵션이 없습니다."
    fi
}

# U-35: 양호는 다른 공유 서비스가 모두 중지됐거나(true) 익명 접근을 허용하지 않는(closed) 경우에만 정한다.
judge_vsftpd_anonymous() {
    local vsftpd_config vsftpd_settings others_stopped="$2" anonymous account
    linux_vsftpd_config "$1"
    [[ -n "$vsftpd_config" ]] || return 0
    anonymous=$(linux_vsftpd_bool anonymous_enable YES)
    command_result+=$'\n'"- 실행 중인 vsftpd의 설정 파일: $vsftpd_config (anonymous_enable 적용값: ${anonymous/unknown/확인 불가})"
    if [[ "$anonymous" == YES ]]; then
        account=$(linux_vsftpd_value ftp_username)
        command_exec getent passwd "${account:-ftp}" >/dev/null 2>&1 || return 0
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="실행 중인 vsftpd가 익명 접속을 허용합니다. anonymous_enable=NO로 설정하세요."
    elif [[ "$anonymous" == NO && "$others_stopped" == true ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 vsftpd가 익명 접속을 막고 있으며 Samba와 NFS는 실행 중이 아닙니다."
    elif [[ "$anonymous" == NO && "$others_stopped" == closed ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 공유 서비스의 설정에 익명 접근을 허용하는 옵션이 없습니다."
    fi
}

# U-57: 0이면 root 거부, 1이면 막는 규칙 없음, 2면 확인 불가다.
linux_vsftpd_pam_root() {
    local service="$1" file rules line target included
    [[ "$service" =~ ^[A-Za-z0-9._-]+$ && -f "/etc/pam.d/$service" ]] || return 2
    rules=$(command_exec LC_ALL=C awk '
        /\\$/ { exit 1 }
        { sub(/#.*/, "") }
        NF == 0 { next }
        $1 == "@include" { print "include " $2; next }
        { type=$1; sub(/^-/, "", type) }
        type != "auth" { next }
        $2 == "include" || $2 == "substack" { print "include " $3; next }
        { $1=""; sub(/^ +/, ""); print "rule " $0 }
    ' "/etc/pam.d/$service" 2>/dev/null) || return 2
    [[ -n "$rules" ]] || return 2
    # 앞의 규칙이 이후 규칙을 건너뛸 수 있으면 거부 목록이 적용된다고 보지 않는다.
    local certain=1 unresolved=0
    while read -r line; do
        case "$line" in
            "include common-account"|"include common-session"|"include common-session-noninteractive"|"include common-password") ;;
            "include "*)
                included="${line#include }"
                [[ "$included" =~ ^(common-auth|password-auth|system-auth)$ && -f "/etc/pam.d/$included" ]] &&
                    command_exec LC_ALL=C awk '
                        { sub(/#.*/, "") }
                        $1 == "@include" { bad=1 }
                        $1 !~ /^-?auth$/ { next }
                        /pam_(listfile|access|succeed_if|time|exec|python)[.]so/ || $2 == "include" || $2 == "substack" { bad=1 }
                        END { exit bad }
                    ' "/etc/pam.d/$included" 2>/dev/null || unresolved=1
                certain=0
                ;;
            "rule "*pam_listfile.so*)
                line="${line#rule }"
                file=""
                for target in $line; do [[ "$target" != file=* ]] || file="${target#file=}"; done
                if [[ ! " $line " =~ ^\ (required|requisite)\  || " $line " != *" item=user "* || " $line " != *" sense=deny "* || "$file" != /* ]]; then
                    unresolved=1 certain=0
                elif [[ -f "$file" ]]; then
                    if ! included=$(command_exec awk '$0 == "root" { n++ } END { print n+0 }' "$file" 2>/dev/null); then
                        unresolved=1
                    elif (( included > 0 )); then
                        (( certain )) || return 2
                        vsftpd_root_source=$file
                        return 0
                    fi
                elif [[ -e "$file" || -L "$file" || " $line " != *" onerr=succeed "* ]]; then
                    unresolved=1
                fi
                ;;
            "rule required "*pam_shells.so*|"rule required "*pam_unix.so*|"rule required "*pam_env.so*|"rule required "*pam_nologin.so*) ;;
            *) unresolved=1 certain=0 ;;
        esac
    done <<< "$rules"
    (( unresolved == 0 )) || return 2
    return 1
}

judge_vsftpd_root() {
    local default_list="$2" vsftpd_config vsftpd_settings vsftpd_root_source="" local_login enabled denied list count="" service outcome
    linux_vsftpd_config "$1"
    [[ -n "$vsftpd_config" ]] || return 0
    local_login=$(linux_vsftpd_bool local_enable NO)
    enabled=$(linux_vsftpd_bool userlist_enable NO)
    denied=$(linux_vsftpd_bool userlist_deny YES)
    command_result+=$'\n'"- 실행 중인 vsftpd의 설정 파일: $vsftpd_config (적용값 local_enable: ${local_login/unknown/확인 불가}, userlist_enable: ${enabled/unknown/확인 불가}, userlist_deny: ${denied/unknown/확인 불가})"
    [[ "$local_login$enabled$denied" != *unknown* ]] || return 0
    if [[ "$local_login" == NO ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 vsftpd가 로컬 계정 로그인을 허용하지 않아(local_enable) root로 접속할 수 없습니다."
        return 0
    fi
    if [[ "$enabled" == YES ]]; then
        list=$(linux_vsftpd_value userlist_file)
        list="${list:-$default_list}"
        [[ "$list" == /* && -f "$list" ]] || return 0
        count=$(command_exec awk '$0 == "root" { n++ } END { print n+0 }' "$list" 2>/dev/null) || return 0
        command_result+=$'\n'"- 적용되는 사용자 목록: $list (root 항목 ${count}건)"
        if [[ "$denied" == YES && "$count" -gt 0 ]] || [[ "$denied" == NO && "$count" -eq 0 ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="실행 중인 vsftpd의 사용자 목록이 root 접속을 막고 있습니다."
            return 0
        fi
    fi
    service=$(linux_vsftpd_value pam_service_name)
    outcome=0
    linux_vsftpd_pam_root "$service" || outcome=$?
    case "$outcome" in
        0)
            command_result+=$'\n'"- PAM 거부 목록: $vsftpd_root_source (root 있음)"
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="실행 중인 vsftpd의 PAM 설정이 root 접속을 막고 있습니다."
            ;;
        1)
            command_result+=$'\n'"- PAM 설정 /etc/pam.d/$service: root를 막는 규칙 없음"
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="실행 중인 vsftpd에 root 접속을 막는 설정이 없습니다. ftpusers 또는 user_list에 root를 추가하세요."
            ;;
        *) command_result+=$'\n'"- PAM의 root 차단 여부: 확인 불가" ;;
    esac
}

# snmpd는 snmp.conf의 [snmpd] 구역도 읽는다. 그 구역이 있거나 읽을 수 없는 파일을 출력한다.
linux_snmp_sections() {
    local file
    for file in /etc/snmp /usr/share/snmp /usr/lib/snmp /usr/lib64/snmp /usr/lib/*/snmp /root/.snmp /var/lib/snmp /var/lib/net-snmp; do
        for file in "$file/snmp.conf" "$file/snmp.local.conf"; do
            [[ -e "$file" || -L "$file" ]] || continue
            command_exec awk 'tolower($0) ~ /^[[:space:]]*\[[[:space:]]*snmpd[[:space:]]*\]/ { found=1 } END { exit found }' "$file" 2>/dev/null ||
                printf '%s\n' "$file"
        done
    done
}

# 실행 중인 snmpd가 읽는 설정 파일을 모두 snmpd_files에 넣는다. 확정하지 못하면 1을 반환한다.
linux_snmpd_files() {
    local file name arg first count=0 index=0 included previous="" named="" skip=0 inside=0
    local -a queue=()
    snmpd_files=() snmpd_local=0 snmpd_trap=0 snmpd_listen=0
    (( EUID == 0 )) || return 1
    for file in /proc/[0-9]*/comm; do
        if ! { read -r name <"$file"; } 2>/dev/null; then
            [[ ! -d "${file%/comm}" ]] || return 1
            continue
        fi
        [[ "$name" != snmptrapd ]] || snmpd_trap=1
        [[ "$name" == snmpd ]] || continue
        count=$((count + 1))
        (( count == 1 )) || return 1
        file="${file%comm}"
        [[ "${file}exe" -ef /usr/sbin/snmpd && -r "${file}cmdline" && -r "${file}environ" ]] || return 1
        command_read -0 "${file}cmdline"
        first=1
        while IFS= read -r -d '' arg; do
            if (( first )); then first=0; continue; fi
            if (( skip > 0 )); then
                skip=$((skip - 1))
                [[ "$arg" != -[Cc]* ]] || return 1
                continue
            fi
            [[ "$previous" != -[cL] ]] || arg="$previous$arg"
            previous="$arg"
            # 값이 없는 옵션은 -fc처럼 묶어 쓸 수 있다.
            [[ ! "$arg" =~ ^-[aAdfhHqrsUVv]+[Cc] ]] || return 1
            # 묶어 쓴 옵션은 값이 있는 마지막 옵션만 남긴다(-fu → -u).
            [[ ! "$arg" =~ ^-[aAdfhHqrsUVv]+([^-].*)$ ]] || arg="-${BASH_REMATCH[1]}"
            case "$arg" in
                -C*|--*) return 1 ;;
                -c) ;;
                -c*) named+="${arg#-c}," ;;
                # 값이 다음 인수에 오는 옵션이다. 나머지 인수는 수신 주소다.
                -LF|-LS) skip=2 ;;
                -g|-I|-l|-m|-M|-n|-p|-P|-S|-u|-x|-Y|-Lf|-LE|-LO|-Ls) skip=1 ;;
                -*|/*|"") ;;
                *)
                    # 수신 주소는 쉼표로 이어 적을 수 있다.
                    while IFS= read -r -d , name; do
                        case "$name" in
                            /*|"") ;;
                            127.*|*:127.*|*127.0.0.1*|*localhost*|*::1*) inside=1 ;;
                            [Uu][Dd][Pp]6:*|[Tt][Cc][Pp]6:*|[Uu][Dd][Pp][Vv]6:*|[Tt][Cc][Pp][Vv]6:*|*[Ii][Pp][Vv]6:*|\[*|[Uu][Nn][Ii][Xx]:*) ;;
                            *) snmpd_listen=1 ;;
                        esac
                    done <<< "$arg," ;;
            esac
        done <"${file}cmdline"
        (( first == 0 )) || return 1
        while IFS= read -r -d '' arg; do
            case "$arg" in
                # 배포판의 시작 옵션 변수는 읽는 파일을 바꾸지 않는다.
                SNMPDOPTS=*|SNMPDRUN=*|SNMPDCOMPAT=*|SNMPTRAPDOPTS=*|SNMPTRAPDRUN=*) ;;
                SNMP*=*) return 1 ;;
            esac
        done <"${file}environ"
    done
    (( count == 1 )) || return 1
    # 외부 주소도 함께 받으면 루프백 전용이 아니다.
    (( snmpd_listen )) || snmpd_local=$inside
    for file in /etc/snmp /usr/share/snmp /usr/lib/snmp /usr/lib64/snmp /usr/lib/*/snmp /root/.snmp /var/lib/snmp /var/lib/net-snmp; do
        for name in snmpd.conf snmpd.local.conf; do
            [[ ! -e "$file/$name" && ! -L "$file/$name" ]] || queue+=("$file/$name")
        done
    done
    (( ${#queue[@]} > 0 )) || return 1
    # -c로 지정한 파일은 위에서 찾은 기본 파일일 때만 모두 읽은 것이다.
    while IFS= read -r -d , name; do
        for file in "${queue[@]}"; do
            [[ "$name" != /* || ! "$name" -ef "$file" ]] || continue 2
        done
        return 1
    done <<< "$named"
    while (( index < ${#queue[@]} )); do
        (( index < 100 )) || return 1
        file="${queue[index]}"
        index=$((index + 1))
        [[ -f "$file" && -r "$file" ]] || return 1
        snmpd_files+=("$file")
        included=$(command_exec LC_ALL=C awk '
            { sub(/\r$/, ""); directive=tolower($1) }
            directive == "includefile" && NF == 2 && $2 ~ /^\// { print "f" $2; next }
            directive == "includedir" && NF == 2 && $2 ~ /^\// { print "d" $2; next }
            directive ~ /^include/ { exit 1 }
        ' "$file" 2>/dev/null) || return 1
        while IFS= read -r name; do
            case "$name" in
                f*) queue+=("${name#f}") ;;
                d*)
                    [[ -d "${name#d}" ]] || continue
                    [[ -r "${name#d}" && -x "${name#d}" ]] || return 1
                    for file in "${name#d}"/*.conf; do
                        [[ ! -e "$file" && ! -L "$file" ]] || queue+=("$file")
                    done
                    ;;
            esac
        done <<< "$included"
    done
}

# 접근을 허용하는 선언만 센다. 문자열(community) 값은 출력하지 않는다.
linux_snmpd_access() {
    command_exec LC_ALL=C awk -v extra="${snmpd_listen:-0}" '
        function all(s) { return s == "" || tolower(s) == "default" || s ~ /^0[.]0[.]0[.]0\/(0|0[.]0[.]0[.]0)$/ }
        function plain(s) { gsub(/^"|"$/, "", s); return s }
        function note(text) { rows=rows "\n  - " FILENAME ":" FNR " " text }
        { sub(/\r$/, "") }
        /^[[:space:]]*(#|$)/ { next }
        /^[[:space:]]*\[/ { doubt++; next }
        { directive=tolower($1) }
        directive ~ /^(ro|rw)community6?$/ {
            if (NF < 2 || $0 ~ /["\\]/ || $3 ~ /^[-#!]/) { doubt++; next }
            if (directive ~ /6$/) {
                legacy6++
                if (all($3) || $3 ~ /^(::|\[::\])\/0$/) broad6++
                note($1 ", 출발지 " ($3 == "" ? "지정 없음" : $3))
                next
            }
            legacy++
            if (all($3)) broad++
            note($1 ", 출발지 " ($3 == "" ? "지정 없음" : $3))
            next
        }
        directive == "com2sec" {
            base=($2 == "-Cn" ? 4 : 2)
            if (NF != base+2 || $0 ~ /["\\]/ || $(base+1) ~ /^!/) { doubt++; next }
            total++
            security[total]=$base; origin[total]=$(base+1); where[total]=FILENAME ":" FNR
            next
        }
        directive == "group" {
            if (NF < 4) { doubt++; next }
            model=tolower($3)
            # 그룹과 접근 규칙은 보안 모델까지 같아야 연결된다.
            if (model == "v1" || model == "v2c") member[$4]=member[$4] " " model ":" $2
            else if (model == "usm") v3group[plain($4)]=v3group[plain($4)] " " $2
            else doubt++
            next
        }
        directive == "access" {
            if (NF != 9) { doubt++; next }
            if (tolower($7 $8 $9) == "nonenonenone") next
            model=tolower($4); level=tolower($5)
            if (model !~ /^(any|v1|v2c|usm)$/ || level !~ /^(noauth|auth|priv)$/) { doubt++; next }
            if (level == "noauth") {
                if (model == "any" || model == "v1") old["v1:" $2]=1
                if (model == "any" || model == "v2c") old["v2c:" $2]=1
            }
            if (model == "any" || model == "usm") modern[$2]=1
            next
        }
        directive ~ /^(ro|rw)user$/ {
            if (NF < 2 || $2 ~ /^-/) { doubt++; next }
            v3++; allowed[plain($2)]=1; note($1 " " $2)
            next
        }
        directive == "createuser" { created[plain($2 == "-e" ? $4 : $2)]=1; next }
        directive == "usmuser" { if ($5 ~ /^".*"$/) created[plain($5)]=1; next }
        directive ~ /^(trapsink|trap2sink|informsink|trapcommunity|proxy)$/ { trap++; next }
        directive ~ /^(com2sec6|com2secunix|authcommunity|authuser|authgroup|authaccess|setaccess)$/ { doubt++; next }
        directive == "agentaddress" {
            line=$0; sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, "", line)
            n=split(line, address, /[,[:space:]]+/)
            for (i=1; i<=n; i++) {
                if (address[i] == "") continue
                listen++
                if (address[i] ~ /^(((udp|tcp)(6|v6|ipv6):)|\[)/) {
                    listen6++
                    if (address[i] !~ /\[::1\](:[0-9]+)?$/) open6++
                }
                if (address[i] ~ /^((udp|tcp)6?:)?(127[.][0-9.]+|localhost|\[::1\])(:[0-9]+)?$/ || address[i] ~ /^unix:/) inside++
                else if (address[i] !~ /^(((udp|tcp)(6|v6|ipv6):)|\[)/) open4++
            }
        }
        END {
            for (i=1; i<=total; i++) {
                usable=0
                n=split(member[security[i]], groups, " ")
                for (j=1; j<=n; j++) if (groups[j] in old) usable=1
                if (!usable) { doubt++; continue }
                legacy++
                if (all(origin[i])) broad++
                rows=rows "\n  - " where[i] " com2sec " security[i] ", 출발지 " origin[i]
            }
            for (name in v3group) {
                n=split(v3group[name], groups, " ")
                for (j=1; j<=n; j++) if (groups[j] in modern) { v3++; allowed[name]=1; break }
            }
            # IPv4용 community는 외부 IPv4 수신 주소가 있을 때만 다른 서버에서 접근할 수 있다. extra는 명령행의 수신 주소다.
            if (listen && !open4 && !extra && broad) {
                rows=rows "\n  - 출발지 제한이 없는 IPv4용 community " broad "건: 외부 IPv4 수신 주소가 없어 전체 허용으로 세지 않음"
                broad=0
            }
            # IPv6용 community는 IPv6 수신 주소가 있을 때만 접근할 수 있다. 다른 근거가 없으면 확인이 필요하다.
            if (listen6) { legacy+=legacy6; if (open6) broad+=broad6 }
            else if (legacy6) {
                rows=rows "\n  - IPv6용 community " legacy6 "건: IPv6 수신 주소가 없어 세지 않음"
                if (!legacy) doubt++
            }
            # 만든 사용자와 허용한 사용자가 같은 경우만 센다.
            for (name in allowed) if (name in created) users++
            printf "%d %d %d %d %d %d %d%s", legacy, broad, v3, users, trap, doubt, (listen > 0 && listen == inside), rows
        }
    ' "${snmpd_files[@]}" 2>/dev/null
}

linux_snmpd_facts() {
    local output file
    snmpd_known=false
    linux_snmpd_files || return 0
    # 중간에 실패한 탐색의 일부 경로는 저장 단계로 넘기지 않는다.
    reference_snmpd_files=("${snmpd_files[@]}")
    output=$(linux_snmpd_access) || return 0
    [[ "${output%%$'\n'*}" =~ ^([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([01])$ ]] || return 0
    snmpd_legacy=${BASH_REMATCH[1]} snmpd_broad=${BASH_REMATCH[2]} snmpd_v3=${BASH_REMATCH[3]}
    snmpd_users=${BASH_REMATCH[4]} snmpd_trap=$((snmpd_trap + BASH_REMATCH[5])) snmpd_doubt=${BASH_REMATCH[6]}
    snmpd_local=$((snmpd_local + BASH_REMATCH[7]))
    command_result+=$'\n'"- 실행 중인 snmpd가 읽는 설정 파일: ${#snmpd_files[@]}개"
    for file in "${snmpd_files[@]}"; do command_result+=$'\n'"  - $file"; done
    command_result+=$'\n'"- 접근 허용 선언: v1·v2c ${snmpd_legacy}건, v3 ${snmpd_v3}건 (해석하지 못한 선언 ${snmpd_doubt}건)"
    [[ "$output" != *$'\n'* ]] || command_result+=$'\n'"${output#*$'\n'}"
    snmpd_sections=$(linux_snmp_sections)
    [[ -z "$snmpd_sections" ]] || command_result+=$'\n'"- [snmpd] 구역이 있거나 읽지 못한 SNMP 공통 설정: ${snmpd_sections//$'\n'/, }"
    [[ "$snmpd_doubt" -gt 0 ]] || snmpd_known=true
}

# U-59: community로 접근할 수 있으면 v3를 함께 써도 v2 이하를 사용하는 것이다.
judge_snmp_version() {
    local snmpd_known snmpd_legacy snmpd_broad snmpd_v3 snmpd_users snmpd_trap snmpd_doubt snmpd_local snmpd_listen snmpd_sections=""
    local -a snmpd_files
    linux_snmpd_facts
    [[ "$snmpd_known" == true ]] || return 0
    if (( snmpd_legacy > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="실행 중인 SNMP가 community 방식(v1·v2c) 접근을 허용합니다. v3 사용자 인증으로 바꾸고 community 설정을 제거하세요."
    elif (( snmpd_v3 > 0 && snmpd_users > 0 && snmpd_trap == 0 )) && [[ -z "$snmpd_sections" ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 SNMP가 v3 사용자 접근만 허용합니다."
    fi
}

# U-61: 허용한 주소가 맞는지는 사람이 확인하고, 모든 출발지를 허용한 경우만 취약으로 정한다.
judge_snmp_source() {
    local snmpd_known snmpd_legacy snmpd_broad snmpd_v3 snmpd_users snmpd_trap snmpd_doubt snmpd_local snmpd_listen snmpd_sections=""
    local -a snmpd_files
    linux_snmpd_facts
    [[ "$snmpd_known" == true ]] && (( snmpd_broad > 0 && snmpd_local == 0 )) || return 0
    # TCP Wrapper로 제한할 수 있으므로 설정이 있으면 사람이 확인한다.
    if [[ -e /etc/hosts.allow || -e /etc/hosts.deny ]]; then
        local file
        for file in /etc/hosts.allow /etc/hosts.deny; do
            [[ -e "$file" ]] || continue
            command_exec awk '/^[[:space:]]*(#|$)/ { next } { found=1 } END { exit found }' "$file" 2>/dev/null || {
                command_result+=$'\n'"- $file: 설정 있음 (SNMP에 적용되는지 확인 필요)"
                return 0
            }
        done
    fi
    diagnosis_result="VULNERABLE"
    status="취약"
    inspection_summary="실행 중인 SNMP가 모든 출발지의 community 접근을 허용합니다. 허용할 네트워크 주소를 지정하세요."
}
