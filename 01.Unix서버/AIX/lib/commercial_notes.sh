# results.sh의 저장 전용 훅 안에서 실행한다. 이미 참고 기록으로 전환된 상태이다.
cn_show() {
    local label="$1" data="$2" row n=0 cap=${3:-20}
    if [[ -z "$data" ]]; then printf -- '- 참고 %s: 없음\n' "$label"; return; fi
    while IFS= read -r row; do
        n=$((n+1))
        if (( n<=cap )); then printf -- '- 참고 %s: %s\n' "$label" "$row"; fi
    done <<< "$data"
    if (( n>cap )); then printf -- '- 참고 %s: 총 %d건, 앞 %d건 이후 생략 (원본 출력 참조)\n' "$label" "$n" "$cap"; fi
}

cn_query() {
    local title="$1" data
    shift
    if ! data=$(command_exec "$@" 2>/dev/null); then data="확인 불가"; fi
    cn_show "$title" "$data"
}

cn_absent() {
    local up="${1%/*}"
    while [[ "$up" == /?*/* && ! -e "$up" && ! -L "$up" ]]; do up="${up%/*}"; done
    [[ ! -e "$1" && ! -L "$1" && -d "${up:-/}" && -x "${up:-/}" ]]
}

cn_file() {
    local path="$1" title="$2 ($1)" rows
    if cn_absent "$path"; then
        rows="파일 없음"
    elif [[ ! -f "$path" || ! -r "$path" ]] ||
        ! rows=$(command_exec LC_ALL=C awk -v pick="${4:-line}" -v pattern="$3" -v sectionFilter="${5:-}" \
            -f "$SCRIPT_DIR/lib/commercial_notes.awk" "$path" 2>/dev/null); then
        rows="확인 불가"
    fi
    cn_show "$title" "$rows"
}

commercial_notes() {
    local os="$1" item="$2" prior="$3" f p val
    local ssh=/etc/ssh/sshd_config auth=/tcb/files/auth
    if [[ "$os" == HP-UX ]]; then ssh=/opt/ssh/etc/sshd_config; fi
    case "$item" in
        U-01)
            cn_file /etc/services telnet '(^telnet[[:space:]]+[^#]*/tcp|^[^#]+/tcp[[:space:]]+telnet([[:space:]]|$))'
            if [[ "${ssh_process:-false}" != true ]]; then
                cn_file "$ssh" PermitRootLogin '^#?[[:space:]]*permitrootlogin([[:space:]=]|$)'
            fi
            case "$os" in
                AIX) cn_file /etc/security/user rlogin '^rlogin[[:space:]]*=' user '^(root|default)$' ;;
                HP-UX)
                    p='^console([[:space:]]|$)'
                    if [[ "${telnet_active:-false}" != true ]]; then p='.*'; fi
                    cn_file /etc/securetty securetty "$p" ;;
                Solaris) cn_file /etc/default/login CONSOLE '^#?[[:space:]]*console[[:space:]]*=' ;;
            esac ;;
        U-02)
            case "$os" in
                AIX) cn_file /etc/security/user '계정별 복잡성' '^(minlen|minalpha|minother|minspecialchar)[[:space:]]*=' user ;;
                HP-UX) cn_file /etc/default/security '정책 주석' '^#+[[:space:]]*(min_password_length|password_history_depth|history|password_m(in|ax)(_weeks|days)|password_min_(digit|special|upper_case|lower_case)_chars)[[:space:]]*=' ;;
                Solaris) cn_file /etc/default/passwd '파일 정책' '^#?[[:space:]]*(min[a-z_]+|max[a-z_]+|history|passlength|namecheck|whitespace|warnweeks)[[:space:]]*=' ;;
            esac ;;
        U-03)
            case "$os" in
                AIX) cn_file /etc/security/user loginretries '^loginretries[[:space:]]*=' user ;;
                HP-UX)
                    if cn_absent "$auth"; then cn_show '인증 방식' 'UnTrusted Mode'
                    elif [[ ! -d "$auth" ]]; then cn_show '인증 방식' '확인 불가'; fi
                    cn_file /etc/default/security 'AUTH_MAXTRIES 주석' '^#+[[:space:]]*auth_maxtries[[:space:]]*=' ;;
                Solaris)
                    cn_file /etc/security/policy.conf '잠금 정책' '^#?[[:space:]]*(unlock_after|lock_after_retries)[[:space:]]*='
                    cn_file /etc/default/login RETRIES '^#?[[:space:]]*retries[[:space:]]*='
                    cn_query '시스템 정보' uname -a ;;
            esac ;;
        U-04)
            if [[ "$os" == HP-UX && -d "$auth" ]]; then
                if cn_absent /etc/shadow; then val=없음
                elif [[ -f /etc/shadow ]]; then val=있음
                else val="확인 불가"; fi
                cn_show /etc/shadow "$val"
            fi ;;
        U-07)
            if [[ "$os" == Solaris && "${status:-}" != 양호 ]]; then
                cn_file "${account_file:-/etc/passwd}" '계정 목록' all accounts
            fi ;;
        # 점검 스크립트가 파일 전체를 원본 출력에 적으므로 고른 행을 다시 적지 않는다.
        U-11) CIIP_COMMAND_LOG='' cn_file /etc/passwd '로그인 차단 시스템 계정' blocked accounts ;;
        U-12)
            cn_show '세션 TMOUT' "${TMOUT:-미설정}"
            cn_show '세션 autologout' "${autologout:-미설정}"
            if [[ "$os" == Solaris ]]; then
                cn_file /etc/.login autologout 'autologout'
                cn_file /etc/default/login TIMEOUT '^#?[[:space:]]*timeout[[:space:]]*='
            else
                for f in /etc/csh.login /etc/csh.cshrc; do cn_file "$f" autologout 'autologout'; done
            fi
            if [[ "$os" != HP-UX ]]; then cn_file /etc/profile TMOUT 'tmout'; fi ;;
        U-13)
            case "$os" in
                HP-UX) cn_file /etc/passwd '계정 목록' all accounts
                    cn_file /etc/shadow '계정별 저장 값' '.*' profile ;;
                Solaris)
                    cn_file /etc/passwd '계정 목록' all accounts
                    cn_file /etc/shadow '계정별 저장 값' '.*' profile
                    cn_file /etc/security/policy.conf CRYPT_DEFAULT '^#?[[:space:]]*crypt_default[[:space:]]*=' ;;
            esac ;;
        U-14) if (( EUID != 0 )); then cn_show '점검 PATH' "$PATH"; fi ;;
        U-16) cn_meta /etc/passwd ;;
        U-17)
            case "$os" in
                AIX) cn_tree startup /etc/rc.d ;;
                HP-UX) cn_tree startup /sbin/rc*.d /sbin/init.d ;;
                Solaris) cn_tree startup /etc/rc*.d /etc/init.d ;;
            esac ;;
        U-18)
            case "$os" in
                AIX) cn_meta /etc/security/passwd /etc/shadow ;;
                Solaris) cn_meta /etc/shadow ;;
                HP-UX) if [[ -d "$auth" ]]; then cn_meta "$auth/system/default" "$auth"/?/*; fi ;;
            esac ;;
        U-19) cn_meta /etc/hosts ;;
        U-20) cn_meta /etc/inetd.conf /etc/xinetd.conf ;;
        U-21) cn_meta /etc/syslog.conf /etc/rsyslog.conf ;;
        U-22) cn_meta /etc/services ;;
        U-23)
            cn_scan_paths
            case "$os" in
                AIX) cn_special /usr/dt/bin/dtaction /usr/dt/bin/dtterm ;;
                HP-UX) cn_special /opt/perf/bin/glance /opt/perf/bin/gpm /opt/video/lbin/camServer /usr/contrib/bin/traceroute /usr/dt/bin/dtappgather /usr/dt/bin/dtprintinfo ;;
                Solaris) cn_special /usr/dt/bin/dtprintinfo /usr/dt/bin/sdtcm_convert /usr/lib/fs/ufs/ufsdump /usr/lib/fs/ufs/ufsrestore /usr/lib/lp/bin/netpr /usr/openwin/bin/ff.core /usr/openwin/bin/kcms_calibrate /usr/openwin/bin/xlock /usr/platform/sun4u/sbin/prtdiag ;;
            esac ;;
        U-24)
            cn_meta /etc/profile /etc/environment /etc/bashrc /etc/bash.bashrc /etc/csh.login /etc/csh.cshrc /etc/profile.d/*.sh
            cn_homes ;;
        U-25) cn_scan_paths; cn_mounts ;;
        U-27)
            cn_services 'login|shell|exec' tcp
            cn_ports r
            cn_meta /etc/hosts.equiv
            cn_homes ;;
        U-28)
            case "$os" in
                AIX) for f in /etc/hosts.allow /etc/hosts.deny; do cn_file "$f" 주석 '^#'; done ;;
                HP-UX)
                    if cn_absent /var/adm/inetd.sec; then cn_file /usr/newconfig/var/adm/inetd.sec '기본 파일' '.*'; fi
                    for f in /var/adm/inetd.sec /etc/ipf/ipf.conf; do cn_file "$f" 주석 '^#'; done ;;
            esac ;;
        U-29) cn_meta /etc/hosts.lpd ;;
        U-30)
            cn_query '점검 세션 umask' umask
            case "$os" in
                AIX) cn_file /etc/security/user '기본 umask' '^umask[[:space:]]*=' user '^default$' ;;
                HP-UX) cn_file /etc/default/security umask '^umask[[:space:]]*=' ;;
                Solaris) for f in /etc/profile /etc/default/login; do cn_file "$f" 'umask 주변' 'umask' near; done ;;
            esac
            if [[ "$os" != Solaris ]]; then cn_file /etc/profile '시스템 프로필' '.*' profile; fi
            cn_homes ;;
        U-31|U-32) cn_homes ;;
        U-34)
            if [[ "$os" == AIX ]]; then cn_file /etc/inetd.conf finger '^#?[[:space:]]*finger([/[:space:]]|$)'
            else cn_services finger; fi ;;
        U-35)
            cn_file /etc/passwd 'FTP 계정' ftp accounts
            cn_ftp
            if [[ "$os" == AIX ]]; then
                cn_file /etc/exports anon anon
                cn_ps 'nfsd'
            else cn_ps 'nfsd|smbd|nmbd|winbindd|samba'; fi
            if [[ "$os" == Solaris ]]; then
                # unix_ref_file anon은 공유 규칙과 기타 anon 행을 함께 기록한다.
                if [[ "$prior" != *"dfstab anon 매핑:"* ]]; then cn_file /etc/dfs/dfstab anon anon; fi
                if [[ "$prior" != *'Samba testparm (/etc/samba/smb.conf)'* ]]; then
                    cn_file /etc/samba/smb.conf 'guest ok' '^guest[[:space:]]+ok[[:space:]]*='
                fi
            elif [[ "$prior" != *'Samba testparm (/usr/lib/smb.conf)'* ]]; then
                cn_file /usr/lib/smb.conf anon anon
            fi ;;
        U-36)
            if [[ "$os" != HP-UX ]]; then cn_services 'login|shell|exec'; fi
            if [[ "$os" != AIX ]]; then cn_file /etc/inetd.conf 'r 서비스' '^#?[[:space:]]*(login|shell|exec)([/[:space:]]|$)'; fi
            if [[ "$os" == HP-UX ]]; then cn_meta /etc/hosts.equiv; cn_homes; fi ;;
        U-37)
            cn_meta /usr/bin/crontab /usr/bin/at /etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny
            for f in /var/adm/cron /etc/cron.d /var/spool/cron/crontabs /var/spool/cron/atjobs; do
                if cn_absent "$f"; then cn_show "$f" 없음
                elif [[ -d "$f" && ! -L "$f" ]]; then cn_query "$f 권한·소유자·그룹" LC_ALL=C find "$f" -xdev -exec ls -ld '{}' +
                else cn_meta "$f"; fi
            done ;;
        U-38) cn_services 'echo|discard|daytime|chargen' ;;
        U-39)
            cn_ps 'nfsd|statd|lockd'
            if [[ "$os" == HP-UX ]]; then cn_file /etc/rc.config.d/nfsconf NFS '^(export[[:space:]]+)?nfs_(client|server)[[:space:]]*='; fi ;;
        U-40)
            cn_ps nfsd
            if [[ "$os" == HP-UX ]]; then cn_query '시스템 정보' uname -a; fi
            if [[ "$os" == Solaris && "$prior" != *'실행 공유: '[0-9]* ]]; then cn_file /etc/dfs/sharetab '공유 목록' '.*'; fi ;;
        U-41) cn_ps 'automount|automountd|autofs|autofsd' ;;
        U-42) cn_file /etc/inetd.conf RPC '(^|[[:space:]/.])rpc([./[:space:]]|$)|^[0-9]+/' ;;
        U-43) cn_ps 'ypbind|ypserv|ypxfrd|yppasswdd|ypupdated|nisd|nis_cachemgr' ;;
        U-44)
            if [[ "$os" != Solaris ]]; then cn_services 'tftp|talk|ntalk'
            elif ! command -v inetadm >/dev/null 2>&1; then cn_file /etc/inetd.conf 'tftp·talk' '^#?[[:space:]]*(tftp|talk|ntalk)([/[:space:]]|$)'; fi ;;
        U-45)
            case "$os" in
                AIX)
                    cn_ps 'master|postfix|exim|exim4'
                    cn_file /etc/rc.tcpip 'sendmail 자동 시작' 'sendmail' ;;
                HP-UX)
                    cn_mail
                    cn_file /etc/rc.config.d/mailservs '메일 자동 시작' '(sendmail|postfix|exim|mail_server)' ;;
                Solaris)
                    if ! command -v postconf >/dev/null 2>&1; then
                        if cn_absent /usr/lib/postfix/postconf; then cn_show 'postconf' 없음
                        else cn_query mail_version /usr/lib/postfix/postconf -h mail_version; fi
                    fi ;;
            esac ;;
        U-46|U-47)
            cn_mail
            if [[ "$item" == U-46 || "$os" != HP-UX ]]; then cn_services smtp; fi ;;
        U-48)
            cn_services smtp
            for f in /etc/mail/sendmail.cf /etc/sendmail.cf; do cn_file "$f" PrivacyOptions '^#?[[:space:]]*o[[:space:]]*(privacyoptions|p)'; done
            if ! command -v postconf >/dev/null 2>&1; then cn_file /etc/postfix/main.cf disable_vrfy_command '^disable_vrfy_command[[:space:]]*='; fi
            for f in /etc/exim/exim.conf /etc/exim.conf /etc/exim4/exim4.conf /etc/exim4/exim4.conf.template /var/lib/exim4/config.autogenerated /exim/exim.conf; do
                cn_file "$f" 'EXPN·VRFY' '(expn|vrfy)'
            done ;;
        U-49)
            case "$os" in
                AIX) cn_file /etc/rc.tcpip 'named 자동 시작' 'named' ;;
                HP-UX) cn_file /etc/rc.config.d/namesrvs NAMED '^(export[[:space:]]+)?named[[:space:]]*='
                    cn_ps 'named[0-9]*' ;;
            esac ;;
        U-50|U-51)
            cn_ps 'named[0-9]*'
            cn_start named
            if [[ "$item" == U-50 ]]; then
                for f in /etc/named.boot /etc/bind/named.boot; do cn_file "$f" xfrnets '^xfrnets[[:space:]]'; done
                cn_file /etc/bind/named.conf.options allow-transfer 'allow-transfer'
            else
                cn_file /etc/bind/named.conf.options 'DNS 옵션·allow-update' '.*' profile
            fi ;;
        U-52)
            cn_file "$ssh" "SSH 서버 설정" ".*" profile
            case "$os" in
                AIX) cn_query 'SSH 서비스' lssrc -s sshd ;;
                HP-UX) cn_ps sshd ;;
                Solaris)
                    cn_query 'SSH 서비스' svcs svc:/network/ssh
                    if ! command -v inetadm >/dev/null 2>&1 || [[ "$prior" != *'확인 불가: 0건'* ]]; then
                        cn_query 'Telnet 서비스' svcs svc:/network/telnet
                    fi ;;
            esac
            if [[ "$os" != Solaris ]]; then cn_file /etc/inetd.conf telnet 'telnet'; fi ;;
        U-53|U-54|U-55|U-56|U-57)
            cn_ftp
            if [[ "$item" == U-57 ]]; then
                for f in /etc/ftpusers /etc/ftpd/ftpusers /etc/inet/ftpusers /etc/ftpdusers /etc/vsftpd.ftpusers \
                    /etc/vsftpd/ftpusers /etc/pure-ftpd/ftpusers /etc/proftpd/ftpusers \
                    /etc/vsftpd.user_list /etc/vsftpd/user_list /etc/user_list; do
                    if ! cn_absent "$f"; then cn_file "$f" 'root 포함' '^[^#]*root'; val=yes; fi
                done
                if [[ -z "${val:-}" ]]; then cn_show 'FTP 사용자 목록' 없음; fi
            fi ;;
        U-59|U-60)
            if [[ "$item" == U-60 && "$os" == HP-UX ]]; then return 0; fi
            case "$os" in
                AIX) set -- /etc/snmpd.conf /etc/snmpdv3.conf /etc/snmp/snmpd.conf ;;
                HP-UX)
                    cn_ps 'snmpd|snmpdm|snmptrapd|snmpd64|snmpagt'
                    for f in /etc/rc.config.d/SnmpMaster /etc/rc.config.d/snmpmaster; do cn_file "$f" SNMP_MASTER_START '^(export[[:space:]]+)?snmp_master_start[[:space:]]*='; done
                    set -- /etc/SnmpAgent.conf /etc/snmpv3.conf /etc/snmpd.conf /etc/SnmpAgent.d/snmpd.conf /etc/snmp/snmpd.conf ;;
                Solaris)
                    if [[ "$item" == U-59 ]]; then
                        cn_ps 'snmpd|snmpdx|snmptrapd|snmpdm|snmpXdmid|mibiisa'
                        cn_start snmp
                    else cn_query '시스템 정보' uname -a; fi
                    set -- /etc/snmp/conf/snmpd.conf /etc/inet/snmpd.conf /etc/sma/snmp/snmpd.conf /etc/net-snmp/snmp/snmpd.conf /etc/snmp/snmpd.conf ;;
            esac
            if [[ -e /etc/snmp/snmpd.local.conf || -L /etc/snmp/snmpd.local.conf ]]; then set -- "$@" /etc/snmp/snmpd.local.conf; fi
            for f do cn_snmp_notes "$f"; done ;;
        U-61) if [[ "$os" == Solaris ]]; then cn_query '시스템 정보' uname -a; fi ;;
        U-62)
            if [[ "$os" != Solaris ]]; then
                for f in /etc/named.conf /etc/bind/named.conf; do cn_file "$f" 'DNS version' '(^|[;{[:space:]])version[[:space:]]'; done
            else cn_file /etc/issue.net '원격 배너 본문' '.*' profile; fi
            if ! command -v postconf >/dev/null 2>&1; then cn_file /etc/postfix/main.cf smtpd_banner '^smtpd_banner[[:space:]]*='; fi
            if ! command -v exim >/dev/null 2>&1 && ! command -v exim4 >/dev/null 2>&1; then
                for f in /etc/exim/exim.conf /exim/exim.conf; do cn_file "$f" smtp_banner '^smtp_banner[[:space:]]*='; done
            fi
            for f in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do cn_file "$f" DisplayLogin '^displaylogin[[:space:]]'; done
            if [[ "$os" == HP-UX ]]; then
                cn_file /etc/ftpd/ftpaccess 'FTP 배너' '^(greeting|banner|suppresshostname|suppressversion)([[:space:]]|$)'
            elif [[ "$prior" == *'SSH 배너: 설정 조회 불가'* || "$prior" == *'sshd: 명령 없음'* ]]; then
                cn_file "$ssh" Banner '^banner[[:space:]=]'
            fi ;;
        U-63) cn_meta /etc/sudoers ;;
        U-64) cn_local_system
            cn_show "점검 세션 환경" "LANG=${LANG:-미설정} LC_ALL=${LC_ALL:-미설정} SHELL=${SHELL:-미설정}"
            cn_query '시스템 정보' uname -a
            case "$os" in
                HP-UX)
                    cn_query '제품·버전' swlist -l product
                    cn_query '장비 모델' model
                    cn_file /etc/issue '운영체제 안내' '.*' profile ;;
                Solaris)
                    if [[ "${release:-}" == 5.11 ]]; then cn_query '로컬 카탈로그 업데이트 후보' pkg list --no-refresh -uv; fi ;;
            esac ;;
        U-65)
            cn_ports ntp
            f=/etc/ntp.conf
            if [[ "$os" == Solaris ]] && ! cn_absent /etc/inet/ntp.conf; then f=/etc/inet/ntp.conf; fi
            cn_file "$f" '시간 동기화' '^(server|peer)[[:space:]]' ;;
        U-66) cn_ps 'syslogd|rsyslogd|syslog-ng|syslog' ;;
        U-67)
            case "$os" in
                AIX) cn_tree logs /var/log /var/adm/messages /var/adm/*.log /var/adm/syslog /var/adm/sulog /var/adm/wtmp /var/adm/cron/log ;;
                HP-UX) cn_tree logs /var/log /var/adm/syslog
                    cn_file "$ssh" 'SSH 로그 설정' '^(syslogfacility|loglevel)[[:space:]=]' ;;
                Solaris) cn_tree logs /var/log /var/adm/messages ;;
            esac
            cn_file /etc/ssh/sshd_config 'SSH 로그 설정' '^(syslogfacility|loglevel)[[:space:]=]' ;;
        U-09) cn_file /etc/group '그룹 목록' all group ;;
        U-10)
            if [[ "$os" != HP-UX ]]; then cn_file /etc/passwd '계정 저장소' all accounts; fi ;;
        U-05)
            if [[ "$os" == AIX ]]; then cn_file /etc/security/user '계정 정책' '.*' profile; fi ;;
        U-15|U-33) cn_mounts ;;
    esac
    case "$os:$item" in
        AIX:U-04) cn_file /etc/security/passwd '저장소 내용' '.*' profile ;;
        AIX:U-13) cn_file /etc/security/passwd '계정별 저장 값' '.*' profile ;;
        AIX:U-10|Solaris:U-10) cn_file /etc/shadow '계정별 저장 값' '.*' profile ;;
    esac
    return 0
}

# ls의 정렬 순서에 의존하지 않는다. 실패한 묶음에서만 누락 경로를 대조한다.
cn_batch() {
    local entry rows line hit
    if rows=$(command_exec LC_ALL=C ls -ld "$@" 2>/dev/null); then
        printf '%s\n' "$rows"
        return
    fi
    [[ -z "$rows" ]] || printf '%s\n' "$rows"
    for entry do
        hit=no
        while IFS= read -r line; do
            if [[ "$line" == *" $entry" || "$line" == *" $entry -> "* ]]; then hit=yes; break; fi
        done <<< "$rows"
        if [[ "$hit" == no ]]; then printf '%s 확인 불가\n' "$entry"; fi
    done
}

cn_collect() {
    local entry count=0 size=0 visible
    local -a pack=()
    for entry do
        [[ "$entry" == /* ]] || continue
        if [[ "$entry" == *$'\n'* || "$entry" == *$'\t'* ]]; then
            ciip_display_name visible "$entry"
            printf '%s 확인 불가\n' "$visible"
        elif cn_absent "$entry"; then
            printf '%s 없음\n' "$entry"
        else
            pack[count]="$entry"
            size=$((size+${#entry}+1))
            count=$((count+1))
            if (( size>=12000 || count>=64 )); then
                cn_batch "${pack[@]}"
                pack=(); count=0; size=0
            fi
        fi
    done
    if (( count )); then cn_batch "${pack[@]}"; fi
}

cn_meta() {
    local lines
    lines=$(cn_collect "$@") || lines="확인 불가"
    cn_show '권한·소유자·그룹' "$lines"
}

cn_tree() {
    local kind="$1" path data issues="" label='로그 파일' cap=15
    local -a dirs=()
    shift
    if [[ "$kind" == startup ]]; then label='기준 충족 시작 파일'; cap=10; fi
    for path do
        if cn_absent "$path"; then continue; fi
        dirs[${#dirs[@]}]="$path"
    done
    if (( ! ${#dirs[@]} )); then cn_show "$label" 없음; return; fi
    # 파일명은 ls 출력에서 나누지 않는다. 개행이 있는 경로는 인수에서 직접 이스케이프한다.
    local -a scan=(find -H "${dirs[@]}" -xdev -type f)
    if [[ "$kind" == startup ]]; then
        scan=(find "${dirs[@]}" -xdev \( -type f -o -type l \))
    fi
    if ! data=$(command_exec LC_ALL=C "${scan[@]}" -exec sh -c '
        kind=$1
        shift
        for path do
            shift
            case "$path" in
                *"
"*)
                    printf "%s\n" "$path" | awk "NR>1 {printf \"%cn\",92} {printf \"%s\", \$0} END {print \" (확인 불가)\"}" ;;
                *) set -- "$@" "$path" ;;
            esac
        done
        [ "$#" -gt 0 ] || exit 0
        if [ "$kind" = startup ]; then
            ls -ldL "$@"
        else
            ls -ld "$@"
        fi
    ' sh "$kind" {} + 2>/dev/null); then issues='확인 불가'; fi
    if [[ "$kind" == startup ]]; then
        data=$(LC_ALL=C awk '
            /^\/.* \(확인 불가\)$/ {print; next}
            $1 ~ /^-/ && length($1)==10 && $3=="root" && substr($1,6,1)!="w" && substr($1,9,1)!="w"
        ' <<< "$data") || issues='확인 불가'
    fi
    if [[ -n "$issues" && -z "$data" ]]; then
        cn_show "$label" "$issues"
        return
    fi
    cn_show "$label" "$data" "$cap"
    if [[ -n "$issues" ]]; then cn_show "$label 일부" "$issues"; fi
}

cn_special() {
    local f hits=""
    cn_meta "$@"
    for f do
        if [[ -f "$f" && ( -u "$f" || -g "$f" ) ]]; then hits+="$f"$'\n'; fi
    done
    cn_show '불필요 여부 확인 대상 SUID·SGID' "${hits%$'\n'}"
}

# 검색 중 이미 수집한 경로만 사용한다. 표시용 이스케이프를 셸 코드로 해석하지 않는다.
cn_scan_paths() {
    local line path group rows root_rows="" total=0
    local -a paths=()
    while IFS= read -r line; do
        case "$item:$line" in
            U-23:'- SUID'*|U-23:'- SGID'*|U-25:'- 일반 파일: '*) ;;
            *) continue ;;
        esac
        path="${line#*: }"
        path="${path%, 소유자*}"
        [[ "$path" == /* ]] || continue
        if [[ "$path" == *\\* ]]; then
            path=$(printf '%b.' "$path"); path="${path%.}"
        fi
        paths[total]="$path"
        total=$((total+1))
        if [[ "$item" == U-23 && "$line" == *', 소유자 UID 0, 권한 '* ]]; then
            root_rows+="${line%%, 소유자 UID*}"$'\n'
        fi
    done <<< "$prior"
    if (( total )); then cn_meta "${paths[@]}"
    elif [[ "$prior" == *미실행* || "$prior" == *미완료* || "$prior" == *'확인 불가'* ]]; then cn_show '검색 파일 속성' '확인 불가'
    else cn_show '검색 파일 속성' 없음; fi
    if [[ "$item" == U-23 && -n "$root_rows" ]]; then cn_show 'root 특수 권한' "${root_rows%$'\n'}"; fi
}

cn_homes() {
    local who uid home shell file path missed="" rows="" attr="" sub n=0
    local accounts="" grouped=""
    local -a selected=()
    if [[ ! -r /etc/passwd || ! -f /etc/passwd ]]; then cn_show '계정별 홈' '확인 불가'; return; fi
    while IFS=: read -r who _ uid _ _ home shell || [[ -n "$who" ]]; do
        [[ "$uid" =~ ^[0-9]+$ && "$who" != [#+-]* ]] || continue
        if [[ "$item" == U-32 ]]; then
            case "${shell##*/}:$os:$who:$uid" in
                false:*|nologin:*|null:*|*:Solaris:nobody:60001|*:Solaris:noaccess:60002|*:Solaris:nobody4:65534) ;;
                *) continue ;;
            esac
            if [[ -z "$home" ]]; then missed+="$who (홈 미지정)"$'\n'
            elif cn_absent "$home"; then missed+="$who $home 없음"$'\n'
            elif [[ ! -d "$home" ]]; then missed+="$who $home 확인 불가"$'\n'; fi
            continue
        fi
        [[ "$home" == /* ]] || continue
        if [[ "$item" == U-31 ]]; then accounts+="$home:$who"$'\n'
        else accounts+="${home%/}/:$who"$'\n'; fi
        case "$item" in
            U-24) set -- .bashrc .profile .dtprofile .history .sh_history .bash_history .bash_profile .bash_login .bash_logout .zshrc .zprofile .zshenv .zlogin .zlogout .cshrc .login .logout .tcshrc .kshrc .env .exrc .netrc ;;
            U-27|U-36) set -- .rhosts ;;
            U-30) set -- .profile ;;
            U-31) set -- '' ;;
        esac
        for sub do
            path="${home%/}/$sub"
            if [[ -z "$sub" ]]; then path="$home"; fi
            if [[ "$item" != U-31 ]] && cn_absent "$path"; then continue; fi
            if [[ "$item" == U-30 && ( ! -f "$path" || -L "$path" || ! -r "$path" ) ]]; then
                missed+="$path 확인 불가"$'\n'; continue
            fi
            selected[n]="$path"; n=$((n+1))
            if (( n==48 )); then
                attr=$(cn_home_pack "${selected[@]}") || attr="확인 불가"
                if [[ -n "$attr" ]]; then rows+="$attr"$'\n'; fi
                selected=(); n=0
            fi
        done
    done < /etc/passwd
    if (( n )); then
        attr=$(cn_home_pack "${selected[@]}") || attr="확인 불가"
        if [[ -n "$attr" ]]; then rows+="$attr"$'\n'; fi
    fi
    rows+="$missed"
    # passwd의 홈과 계정은 콜론으로 구분된다. 속성·프로필 원문은 건드리지 않는다.
    if [[ -n "$accounts" && -n "$rows" ]] && grouped=$(LC_ALL=C awk -F: -v item="$item" '
        !data && length($0) == 0 { data=1; next }
        !data {
            # awk마다 대입과 존재 확인의 순서가 다르므로 먼저 나누어 확인한다.
            if ($1 in names) names[$1]=names[$1] ", " $2
            else names[$1]=$2
            next
        }
        NF == 1 && /^\// && / (없음|확인 불가)$/ {
            home=$0
            sub(/ (없음|확인 불가)$/, "", home)
            if (item != "U-31") sub(/[^/]*$/, "", home)
            if (home in names) {
                if (!seen[$0]++) print $0 " (계정: " names[home] ")"
                next
            }
        }
        { print }
    ' <<< "$accounts"$'\n'"${rows%$'\n'}"); then
        rows="$grouped"
    fi
    cn_show '계정별 홈' "${rows%$'\n'}"
}

cn_home_pack() {
    if [[ "$item" == U-30 ]]; then
        command_exec LC_ALL=C awk '/(^|[; \t])(TMOUT[ \t]*=|umask[ \t])/ && !/^[ \t]*#/ {print FILENAME ": " $0}' "$@" 2>/dev/null
    else cn_collect "$@"; fi
}

cn_services() {
    cn_file /etc/services "$1" "^($1)[[:space:]]+[0-9]+/${2:-(tcp|udp)}([[:space:]]|$)"
}

cn_net() {
    LC_ALL=C netstat -an | LC_ALL=C awk -v mode="$1" '
        mode=="r" && $NF=="LISTEN" && ($1 ~ /[.:](512|513|514)$/ || $4 ~ /[.:](512|513|514)$/) {print}
        /^UDP/ {udp=1}
        /^(TCP|SCTP|RAW)/ {udp=0}
        mode=="ntp" && ((udp && $1 ~ /[.:]123$/) || ($1 ~ /^udp/ && $4 ~ /[.:]123$/)) {print}'
}

cn_ports() {
    local lines
    if ! lines=$(set -o pipefail; command_pipeline "netstat -an | awk (수신 포트 $1)" cn_net "$1" 2>/dev/null); then lines='확인 불가'; fi
    cn_show "$1 수신 포트" "$lines"
}

# 명령 열에서 일치한 데몬의 줄을 인수까지 그대로 기록한다.
cn_ps_rows() {
    LC_ALL=C UNIX95=1 ps -ef | LC_ALL=C awk -v names="$1" '
        $2 ~ /^[0-9]+$/ {
            for (i=8;i<=9 && i<=NF;i++) {
                cmd=$i; sub(/^.*\//,"",cmd); sub(/^(rpc|in)[.]/,"",cmd); sub(/:$/,"",cmd)
                if (cmd ~ ("^(" names ")$")) {print; break}
                if ($i !~ /^[0-9]+(:[0-9]+)+$/) break
            }
        }'
}

cn_ps() {
    local data
    if ! data=$(set -o pipefail; command_pipeline "LC_ALL=C UNIX95=1 ps -ef | awk (명령 이름 $1)" cn_ps_rows "$1" 2>/dev/null); then data='확인 불가'; fi
    cn_show "프로세스 $1" "$data"
}

cn_ftp() {
    local cfg
    cn_services ftp
    for cfg in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        cn_file "$cfg" listen_port '^listen_port[[:space:]]*='
        case "$item" in
            U-53) cn_file "$cfg" ftpd_banner '^ftpd_banner[[:space:]]*=' banner ;;
            U-56) cn_file "$cfg" 'userlist 설정' '^userlist_(enable|deny)[[:space:]]*=' ;;
            U-57) cn_file "$cfg" userlist_enable '^userlist_enable[[:space:]]*=' ;;
        esac
    done
    for cfg in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
        cn_file "$cfg" Port '^port[[:space:]]'
        case "$item" in
            U-53) cn_file "$cfg" ServerIdent '^serverident[[:space:]]' banner ;;
            U-56) cn_file "$cfg" 'UseFtpUsers·Limit LOGIN' '^useftpusers[[:space:]]' limit ;;
        esac
    done
}

cn_mail() {
    cn_ps 'sendmail|smtpd|master|postfix|exim|exim4'
}

cn_start() {
    local folder entry rows="" needle="$1"
    if [[ "$needle" == snmp ]]; then set -- /etc/rc3.d
    else set -- /etc/rc*.d /etc/rc.d/rc*.d /sbin/rc*.d; fi
    for folder do
        if cn_absent "$folder"; then continue; fi
        if [[ ! -d "$folder" || ! -r "$folder" || ! -x "$folder" ]]; then rows+="$folder 확인 불가"$'\n'; continue; fi
        for entry in "$folder"/S*"$needle"*; do
            if [[ -e "$entry" || -L "$entry" ]]; then rows+="$entry"$'\n'; fi
        done
    done
    cn_show "$needle 시작 스크립트" "${rows%$'\n'}"
}

# 네트워크 파일 시스템은 열지 않는다. U-15·25에서 읽은 마운트 표를 재사용한다.
cn_mount_rows() {
    local src="$1" platform="$2" input="$3"
    local -a filter=(-v pick=mounts -v platform="$platform" -v src="$src" -f "$SCRIPT_DIR/lib/commercial_notes.awk")
    if [[ "$src" == recorded ]]; then
        LC_ALL=C awk "${filter[@]}" "$input"
    elif [[ "$platform" == AIX ]]; then
        LC_ALL=C mount | LC_ALL=C awk "${filter[@]}"
    else
        [[ -f /etc/mnttab && -r /etc/mnttab ]] || return 1
        LC_ALL=C awk "${filter[@]}" /etc/mnttab
    fi
}

cn_mounts() {
    local mainlog="${CIIP_REFERENCE_MAIN:-}.text" listing=""
    if [[ -f "$mainlog" && -r "$mainlog" ]] &&
        listing=$(command_pipeline "awk (기존 마운트 표에서 원격 경로·종류·주소 선택)" cn_mount_rows recorded "$os" "$mainlog" 2>/dev/null); then
        :
    elif ! listing=$(set -o pipefail; command_pipeline "${os} 로컬 마운트 표 | awk (원격 경로·종류·주소)" cn_mount_rows local "$os" "" 2>/dev/null); then
        listing="확인 불가"
    fi
    cn_show '검색하지 않은 네트워크 마운트' "$listing"
}

cn_snmp_notes() {
    local path="$1" line_data label="SNMP 지시자 ($1)"
    if cn_absent "$path"; then line_data="파일 없음"
    elif [[ ! -f "$path" || ! -r "$path" ]] ||
        ! line_data=$(command_exec LC_ALL=C awk -v pick=snmp_details \
            -f "$SCRIPT_DIR/lib/commercial_snmp_notes.awk" "$path" 2>/dev/null); then
        line_data="확인 불가"
    fi
    cn_show "$label" "$line_data"
}

# 로컬 커널 표만 읽고 원격 호스트 이름은 조회하지 않는다.
cn_local_system() {
    local interfaces host_rows
    if interfaces=$(command_exec LC_ALL=C netstat -in 2>/dev/null); then
        cn_show '네트워크 인터페이스' "$interfaces"
    else
        cn_show '네트워크 인터페이스' '확인 불가'
    fi
    if [[ "$os" == HP-UX ]]; then
        if cn_absent /etc/hosts; then host_rows="파일 없음"
        elif [[ -z "$interfaces" || ! -f /etc/hosts || ! -r /etc/hosts ]] ||
            ! host_rows=$(command_exec LC_ALL=C awk -v table="$interfaces" '
                BEGIN {
                    n=split(table,rows,"\n")
                    for (i=1;i<=n;i++) {
                        split(rows[i],fields," ")
                        if (fields[4] ~ /^[0-9a-fA-F:.]+$/ && fields[4] ~ /[.:]/) own[fields[4]]=1
                    }
                }
                $1 in own {print}
                END {if (!n) exit 2}
            ' /etc/hosts 2>/dev/null); then host_rows="확인 불가"; fi
        cn_show '/etc/hosts 로컬 주소' "$host_rows"
    fi
    cn_query '라우팅 표' LC_ALL=C netstat -rn
    cn_query '연결 상태' LC_ALL=C netstat -n
    cn_query '프로세스 소유자·PID·PPID·시작 시각·명령 인수' LC_ALL=C UNIX95=1 ps -e -o user,pid,ppid,stime,args
}
