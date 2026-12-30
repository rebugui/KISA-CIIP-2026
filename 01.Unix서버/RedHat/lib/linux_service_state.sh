#!/bin/bash

# 프로세스 이름으로 식별되지 않는 서비스가 있으면 주소만 남기고 판정을 보류한다.
linux_service_listeners() {
    local kind="$1" ports protocols='tcp|udp' rows file
    local -a tables=(/proc/net/tcp)
    case "$kind" in
        smtp) ports='25|465|587'; protocols=tcp ;;
        ftp) ports=21; protocols=tcp ;;
        snmp) ports='161|10161' ;;
        nfs) ports=2049 ;;
        dns) ports=53 ;;
        rpc) ports=111 ;;
        samba) ports='139|445'; protocols=tcp ;;
        *) return 1 ;;
    esac
    if rows=$(command_exec ss -H -tuln 2>/dev/null); then
        awk -v ports="$ports" -v protocols="$protocols" -v kind="$kind" '
            NF == 0 { next }
            $1 !~ /^(tcp|udp)6?$/ || $5 !~ /:[0-9]+$/ { exit 1 }
            $1 !~ ("^(" protocols ")6?$") || $5 !~ (":(" ports ")$") { next }
            kind == "dns" && $5 ~ /^(127[.]|\[::1(%[^]]+)?\]:|::1:53$)/ { next }
            { print "  - " $1 " " $5 }
        ' <<< "$rows"
        return
    fi
    [[ "$protocols" == tcp ]] || tables+=(/proc/net/udp)
    for file in "${tables[@]}"; do
        [[ ! -e "${file}6" && ! -e /proc/net/if_inet6 ]] || tables+=("${file}6")
    done
    command_exec awk -v ports="$ports" -v kind="$kind" '
        function number(s,    i,n) {
            for (i=1;i<=length(s);i++) n=16*n+index("0123456789ABCDEF",toupper(substr(s,i,1)))-1
            return n
        }
        function address(s,   i,j,ip,word) {
            for (i=1;i<=length(s);i+=8)
                for (j=6;j>=0;j-=2) ip=ip substr(s,i+j,2)
            if (length(ip)==8)
                return number(substr(ip,1,2)) "." number(substr(ip,3,2)) "." number(substr(ip,5,2)) "." number(substr(ip,7,2))
            for (i=1;i<=32;i+=4) word=word (i==1 ? "" : ":") sprintf("%x",number(substr(ip,i,4)))
            return "[" word "]"
        }
        FNR==1 { if ($2!="local_address") exit 1; next }
        {
            proto=FILENAME ~ /udp/ ? "udp" : "tcp"
            if (proto=="tcp" ? $4!="0A" : ($4!="07" || $3 !~ /^0+:0000$/)) next
            if (split($2,a,":")!=2 || $2 !~ /^[[:xdigit:]]+:[[:xdigit:]]+$/) exit 1
            port=number(a[2])
            if (port !~ ("^(" ports ")$")) next
            ip=address(a[1])
            if (kind=="dns" && (ip ~ /^127[.]/ || ip=="[0:0:0:0:0:0:0:1]")) next
            print "  - " proto " " ip ":" port
        }
    ' "${tables[@]}" 2>/dev/null
}

read_linux_service_state() {
    local kind="$1"
    local daemons names result init="" file process_name threads states
    local running=0 unknown=0 readable=0 inetd=0 xinetd=0 off=" " on=" "
    local units=()
    case "$kind" in
        smtp)
            # master는 Postfix, smtpd는 Postfix·OpenSMTPD 프로세스다.
            daemons='sendmail|sendmail-mta|master|exim([0-9.-]*)|smtpd|qmail-send|qmail-smtpd'
            names='smtp|smtps|submission'
            units=('sendmail*' 'sm-client*' 'postfix*' 'exim*' 'opensmtpd*' 'smtpd*' 'qmail*' 'smtp*' 'submission*')
            ;;
        dns)
            daemons='named([-_0-9].*)?|pdns_server(-.*)?|pdns_recursor|nsd(: .*)?|knotd|unbound|dnsmasq|coredns'
            names='domain|dns'
            units=('named*' 'bind9*' 'pdns*' 'nsd*' 'knot*' 'unbound*' 'dnsmasq*' 'coredns*')
            ;;
        samba)
            daemons='smbd|nmbd|samba|samba-.+'
            names='netbios-ssn|netbios-ns|netbios-dgm|microsoft-ds|smb'
            units=('smb*' 'nmb*' 'samba*')
            ;;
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
    if { read -r init </proc/1/comm; } 2>/dev/null; then
        command_processes
        for file in /proc/[0-9]*/comm; do
            { read -r process_name <"$file"; } 2>/dev/null || continue
            readable=$((readable + 1))
            if [[ "$kind" == dns ]]; then
                case "$process_name" in
                    named-checkconf|named-checkzone|named-compilezo*|named-rrchecker|named-journalpr*) continue ;;
                esac
            fi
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

    local state_label="확인 불가" listeners="" port_note=""
    if (( running == 0 && unknown == 0 )); then
        if ! listeners=$(linux_service_listeners "$kind"); then
            unknown=1
            port_note=$'\n- 기본 포트 수신: 확인 불가'
        elif [[ -n "$listeners" ]]; then
            unknown=1
            port_note=$'\n- 기본 포트 수신 (서비스 확인 필요)\n'"$listeners"
        else
            port_note=$'\n- 기본 포트 수신: 없음'
        fi
    fi
    service_state=unknown
    if (( running > 0 )); then
        service_state=running state_label="실행 중"
    elif (( unknown == 0 )); then
        service_state=stopped state_label="중지"
    fi
    service_evidence="- 서비스 상태: ${state_label} (실행·온디맨드 근거 ${running}건, 조회 불가 ${unknown}건)$port_note"
}

# 중지가 확인되면 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
apply_linux_service_state() {
    local label="$1"
    command_result+=$'\n'"${service_evidence}"
    if [[ "$service_state" == stopped ]]; then
        diagnosis_result="N/A"
        status="N/A"
        inspection_summary="${label}의 알려진 서버 프로그램 실행, 기본 포트 수신 및 동작하는 온디맨드 기동 설정이 없어 해당 없음입니다."
    elif [[ "$service_state" != running ]]; then
        command_result+=$'\n'"- 설정 점검 결과(참고): ${status} - ${inspection_summary}"
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="${label} 서비스의 실행 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요."
    fi
}

# 표준 경로의 상위 마스크를 하위 배포 파일보다 먼저 적용한다.
linux_units_absent() {
    local dir name file unit init states load source_path
    local -A masked=()
    local -a patterns=()
    for dir in /{etc,run,usr/local/lib,usr/lib,lib}/systemd/system; do
        [[ -e "$dir" || -L "$dir" ]] || continue
        [[ -d "$dir" && -r "$dir" && -x "$dir" ]] || return 2
        for name in "$@"; do
            for file in "$dir/$name.service" "$dir/$name.socket" "$dir/$name@"*.service; do
                [[ -e "$file" || -L "$file" ]] || continue
                unit=${file##*/}
                [[ -z "${masked[$unit]:-}" ]] || continue
                [[ -L "$file" && "$file" -ef /dev/null ]] || return 1
                masked[$unit]=1
            done
        done
    done
    { read -r init </proc/1/comm; } 2>/dev/null || return 2
    [[ "$init" == systemd ]] || return 0
    for name in "$@"; do
        patterns+=("$name.service" "$name.socket" "$name@*.service")
    done
    states=$(command_exec LC_ALL=C systemctl list-units --all --plain --no-legend --type=service,socket "${patterns[@]}" 2>/dev/null) || return 2
    while read -r unit load _; do
        [[ -n "$unit" ]] || continue
        case "$load" in
            not-found|masked) continue ;;
            loaded) ;;
            *) return 2 ;;
        esac
        source_path=$(command_exec systemctl show -p FragmentPath -p SourcePath "$unit" 2>/dev/null) || return 2
        [[ "$source_path" == *FragmentPath=/run/systemd/generator* && "$source_path" == *SourcePath=/etc/init.d/* ]] || return 1
    done <<< "$states"
    return 0
}

# 호출부는 absent가 확인된 경우에만 남은 설정을 실행 근거에서 제외한다.
read_linux_inetd_state() {
    local dir name file init rc=0
    local -a names=(inetd openbsd-inetd inetutils-inetd rlinetd xinetd)
    local found=0 unknown=0
    inetd_state=unknown
    (( EUID == 0 )) || unknown=1
    for dir in /sbin /usr/sbin /usr/local/sbin /bin /usr/bin /usr/local/bin; do
        if [[ ! -d "$dir" || ! -r "$dir" || ! -x "$dir" ]]; then
            unknown=1
            continue
        fi
        for name in "${names[@]}"; do
            if [[ -e "$dir/$name" || -L "$dir/$name" ]]; then
                found=1
            fi
        done
    done
    if { read -r init </proc/1/comm; } 2>/dev/null; then
        command_processes
        for file in /proc/[0-9]*/comm; do
            if ! { read -r name <"$file"; } 2>/dev/null; then
                [[ ! -d "${file%/comm}" ]] || unknown=1
                continue
            fi
            case "$name" in
                inetd|openbsd-inetd|inetutils-inetd|rlinetd|xinetd) found=1 ;;
                busybox) unknown=1 ;;
            esac
        done
    else
        unknown=1
    fi
    linux_units_absent "${names[@]}" || rc=$?
    case $rc in
        1) found=1 ;;
        2) unknown=1 ;;
    esac
    if (( found )); then
        inetd_state=present
        inetd_evidence="- inetd·xinetd: 파일·프로세스 또는 유닛 있음"
    elif (( unknown )); then
        inetd_evidence="- inetd·xinetd: 확인 불가"
    else
        inetd_state=absent
        inetd_evidence="- inetd·xinetd: 표준 경로의 실행 파일·유닛과 실행 중인 프로세스 없음"
    fi
    for name in "${names[@]}"; do
        if [[ -f /etc/init.d/$name ]]; then
            inetd_evidence+=$'\n'"  - /etc/init.d/$name (참고)"
        fi
    done
}

# U-50과 같은 -c 경로 확인. 명시한 후보도 실행 경로와 대조한다.
linux_named_config() {
    local file name arg previous path matched="" count=0 exe
    named_config=""
    (( EUID == 0 )) || return 0
    for file in /proc/[0-9]*/comm; do
        if ! { read -r name <"$file"; } 2>/dev/null; then
            [[ ! -d "${file%/comm}" ]] || return 0
            continue
        fi
        case "$name" in
            named|named-sdb|named-pkcs11) ;;
            named-checkconf|named-checkzone|named-compilezo*|named-rrchecker|named-journalpr*) continue ;;
            named[-_]*|named[0-9]*|pdns_server*|pdns_recursor|nsd|"nsd: "*|knotd|unbound|dnsmasq|coredns) return 0 ;;
            *) continue ;;
        esac
        count=$((count + 1))
        (( count == 1 )) || return 0
        path="$1" previous=""
        exe="${file%comm}exe"
        file="${file%comm}cmdline"
        [[ -r "$file" ]] || return 0
        command_read -0 "$file"
        {
            IFS= read -r -d '' arg || return 0
            if [[ -e "$exe" ]]; then
                [[ "$exe" -ef /usr/sbin/named ]] || return 0
            else
                [[ "$arg" == /* && "$arg" -ef /usr/sbin/named ]] || return 0
            fi
            previous=$arg
            while IFS= read -r -d '' arg; do
                if [[ "$previous" == -c ]]; then path="$arg"
                elif [[ "$arg" == -t* ]]; then return 0
                elif [[ "$arg" == -c?* ]]; then path="${arg#-c}"
                fi
                previous="$arg"
            done
        } <"$file" || return 0
        [[ -n "$previous" && "$previous" != -c && "$path" == /* && -f "$path" ]] || return 0
        matched=$path
    done
    named_config=$matched
}

# allow-transfer를 적지 않은 영역에 적용되는 기본값. BIND 9.18까지는 any, 9.20부터는 none이다.
# 실행 중인 파일의 버전을 확인하지 못하거나 외부에서 접속할 수 없으면 빈 값으로 두어 수동진단을 유지한다.
linux_named_transfer_default() {
    local file name listeners
    named_transfer_default="" named_version=""
    for file in /proc/[0-9]*/comm; do
        { read -r name <"$file"; } 2>/dev/null || continue
        [[ "$name" != named || "${file%comm}exe" -ef /usr/sbin/named ]] || return 0
    done
    named_version=$(command_exec /usr/sbin/named -v 2>/dev/null) || return 0
    [[ "$named_version" =~ ^BIND\ (9[.]([0-9]+)[.][0-9]+) ]] || return 0
    named_version=${BASH_REMATCH[1]}
    if (( 10#${BASH_REMATCH[2]} >= 20 )); then
        named_transfer_default=none
    elif (( 10#${BASH_REMATCH[2]} <= 18 )) &&
         listeners=$(linux_service_listeners dns) && [[ -n "$listeners" ]]; then
        named_transfer_default=any
    fi
}

# named-checkconf -p -x의 정규화된 영역과 ACL을 U-50처럼 블록별로 구분한다.
# 예외 정책이나 상속 관계를 따져야 하는 설정은 자동 판정하지 않는다.
linux_updates_blocked() {
    awk '
        $1 ~ /^(view|update-policy|include|plugin|catalog-zones|dlz|dyndb|in-view)$/ { exit 1 }
        # rndc addzone으로 더한 영역은 이 출력에 나오지 않는다.
        $1 == "allow-new-zones" && $2 == "yes;" { exit 1 }
        $1 == "allow-update" || $1 == "allow-update-forwarding" {
            if (NF != 2 || $2 != "{") exit 1
            if ((getline) <= 0 || NF != 1 || $1 !~ /^(none|"none");$/) exit 1
            if ((getline) <= 0 || NF != 1 || $1 != "};") exit 1
            next
        }
        $1 == "zone" && depth == 0 { zone=1; type="" }
        zone && depth == 1 && $1 == "type" { type=$2 }
        # "} keys {" 같은 행은 닫고 다시 열어 깊이가 같다.
        /^[[:space:]]*}.*[{][[:space:]]*$/ { next }
        /[{][[:space:]]*$/ { depth++; next }
        /^[[:space:]]*};[[:space:]]*$/ {
            if (--depth < 0) exit 1
            if (zone && !depth) {
                if (type ~ /^(primary|master);$/) primary++
                else if (type !~ /^(secondary|slave|forward|stub|static-stub|hint|redirect);$/) exit 1
                zone=0
            }
        }
        END { if (depth || zone || !primary) exit 1; print primary }
    '
}
