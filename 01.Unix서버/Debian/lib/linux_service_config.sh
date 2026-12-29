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

# U-35: 양호는 다른 공유 서비스가 모두 중지된 경우에만 정한다.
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

# 실행 중인 snmpd가 읽는 설정 파일을 모두 snmpd_files에 넣는다. 확정하지 못하면 1을 반환한다.
linux_snmpd_files() {
    local file name arg first count=0 index=0 included
    local -a queue=()
    snmpd_files=() snmpd_local=0 snmpd_trap=0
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
            case "$arg" in
                -C*|-c*|--*) return 1 ;;
                *127.0.0.1*|*localhost*|*::1*) snmpd_local=1 ;;
            esac
        done <"${file}cmdline"
        (( first == 0 )) || return 1
        while IFS= read -r -d '' arg; do
            [[ "$arg" != SNMP*=* ]] || return 1
        done <"${file}environ"
    done
    (( count == 1 )) || return 1
    for file in /etc/snmp /usr/share/snmp /usr/lib/snmp /usr/lib64/snmp /usr/lib/*/snmp /root/.snmp /var/lib/snmp /var/lib/net-snmp; do
        for name in snmpd.conf snmpd.local.conf; do
            [[ ! -e "$file/$name" && ! -L "$file/$name" ]] || queue+=("$file/$name")
        done
    done
    (( ${#queue[@]} > 0 )) || return 1
    while (( index < ${#queue[@]} )); do
        (( index < 100 )) || return 1
        file="${queue[index]}"
        index=$((index + 1))
        [[ -f "$file" && -r "$file" ]] || return 1
        snmpd_files+=("$file")
        included=$(command_exec LC_ALL=C awk '
            { directive=tolower($1) }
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
    command_exec LC_ALL=C awk '
        function all(s) { return s == "" || tolower(s) == "default" || s ~ /^0[.]0[.]0[.]0\/(0|0[.]0[.]0[.]0)$/ }
        function plain(s) { gsub(/^"|"$/, "", s); return s }
        function note(text) { rows=rows "\n  - " FILENAME ":" FNR " " text }
        { sub(/\r$/, "") }
        /^[[:space:]]*(#|$)/ { next }
        /^[[:space:]]*\[/ { doubt++; next }
        { directive=tolower($1) }
        directive ~ /^(ro|rw)community$/ {
            if (NF < 2 || $0 ~ /["\\]/ || $3 ~ /^[-#!]/) { doubt++; next }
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
        directive ~ /^(rocommunity6|rwcommunity6|com2sec6|com2secunix|authcommunity|authuser|authgroup|authaccess|setaccess)$/ { doubt++; next }
        directive == "agentaddress" {
            line=$0; sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, "", line)
            n=split(line, address, /[,[:space:]]+/)
            for (i=1; i<=n; i++) {
                if (address[i] == "") continue
                listen++
                if (address[i] ~ /^((udp|tcp)6?:)?(127[.][0-9.]+|localhost|\[::1\])(:[0-9]+)?$/ || address[i] ~ /^unix:/) inside++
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
    output=$(linux_snmpd_access) || return 0
    [[ "${output%%$'\n'*}" =~ ^([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([0-9]+)\ ([01])$ ]] || return 0
    snmpd_legacy=${BASH_REMATCH[1]} snmpd_broad=${BASH_REMATCH[2]} snmpd_v3=${BASH_REMATCH[3]}
    snmpd_users=${BASH_REMATCH[4]} snmpd_trap=$((snmpd_trap + BASH_REMATCH[5])) snmpd_doubt=${BASH_REMATCH[6]}
    snmpd_local=$((snmpd_local + BASH_REMATCH[7]))
    command_result+=$'\n'"- 실행 중인 snmpd가 읽는 설정 파일: ${#snmpd_files[@]}개"
    for file in "${snmpd_files[@]}"; do command_result+=$'\n'"  - $file"; done
    command_result+=$'\n'"- 접근 허용 선언: v1·v2c ${snmpd_legacy}건, v3 ${snmpd_v3}건 (해석하지 못한 선언 ${snmpd_doubt}건)"
    [[ "$output" != *$'\n'* ]] || command_result+=$'\n'"${output#*$'\n'}"
    [[ "$snmpd_doubt" -gt 0 ]] || snmpd_known=true
}

# U-59: community로 접근할 수 있으면 v3를 함께 써도 v2 이하를 사용하는 것이다.
judge_snmp_version() {
    local snmpd_known snmpd_legacy snmpd_broad snmpd_v3 snmpd_users snmpd_trap snmpd_doubt snmpd_local
    local -a snmpd_files
    linux_snmpd_facts
    [[ "$snmpd_known" == true ]] || return 0
    if (( snmpd_legacy > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="실행 중인 SNMP가 community 방식(v1·v2c) 접근을 허용합니다. v3 사용자 인증으로 바꾸고 community 설정을 제거하세요."
    elif (( snmpd_v3 > 0 && snmpd_users > 0 && snmpd_trap == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="실행 중인 SNMP가 v3 사용자 접근만 허용합니다."
    fi
}

# U-61: 허용한 주소가 맞는지는 사람이 확인하고, 모든 출발지를 허용한 경우만 취약으로 정한다.
judge_snmp_source() {
    local snmpd_known snmpd_legacy snmpd_broad snmpd_v3 snmpd_users snmpd_trap snmpd_doubt snmpd_local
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
