#!/bin/bash
# 판정 완료 뒤 별도 셸에서만 호출한다. 명령 로그에도 선별한 필드만 남긴다.
linux_note() {
    local label="$1" value="$2" part shown
    ciip_display_name label "$label"
    while IFS= read -r part; do
        ciip_display_name shown "$part"
        case "$label" in
            /etc/exports\ *) printf '%s\n' "- /etc/exports: 참고 ${label#* } $shown" ;;
            *) printf '%s\n' "- 참고 $label: $shown" ;;
        esac
    done <<< "${value:-없음}"
}

linux_readable() {
    local parent="$1"
    while [[ ! -e "$parent" && ! -L "$parent" && "$parent" == /?*/* ]]; do parent=${parent%/*}; done
    if [[ ! -e "$1" && ! -L "$parent" && -d "$parent" && -x "$parent" ]]; then
        linux_note "$2" "없음"
    elif [[ ! -f "$1" || ! -r "$1" ]]; then
        linux_note "$2" "확인 불가"
    else
        return 0
    fi
    false
}

linux_rows() {
    local path="$1" label="$1 $2" program="$3" rows
    shift 3
    linux_readable "$path" "$label" || return 0
    if [[ "$path" -ef /etc/shadow || "$path" -ef /etc/gshadow ]]; then
        linux_note "$label" '확인 불가 (보호 파일)'
        return 0
    fi
    rows=$(command_exec LC_ALL=C awk "$@" '
        /-----BEGIN .*PRIVATE KEY-----/ {private_block=1}
        private_block {
            if (/-----END .*PRIVATE KEY-----/) private_block=0
            filtered=1; next
        }
        {sub(/\r$/, "")}
        # U-61은 커뮤니티 이름을 먼저 버리고 검증된 범위 필드만 재구성한다.
        !(snmp_acl && tolower($1) ~ /^(ro|rw)community6?$/) &&
            ($0 ~ /:\/\// || ($1 !~ /^-?password$/ && tolower($0) ~ /(password|passwd|secret|token)[[:space:]]*=/)) {
            filtered=1; next
        }
    '"$program" "$path" 2>/dev/null) || rows="확인 불가"
    linux_note "$label" "$rows"
}

# 경로는 인자 배열에만 보관한다. stat의 모든 행이 확인된 묶음만 순서대로 연결한다.
# 일부 실패하면 성공한 경로를 추측하지 않고 해당 묶음만 나눠 다시 읽는다.
linux_stat_batch() {
    local rows row shown middle idx=0 ok=true
    local -a attrs=()
    (( $# )) || return 0
    rows=$(command_exec LC_ALL=C stat ${ref_follow:+"$ref_follow"} -c "$ref_format" "$@" 2>/dev/null) || ok=false
    if [[ "$ok" == true && -n "$rows" ]]; then
        while IFS= read -r row; do attrs+=("$row"); done <<< "$rows"
        if (( ${#attrs[@]} == $# )); then
            for row in "$@"; do
                ciip_display_name shown "$row"
                if [[ "$ref_id" == U-67 ]]; then
                    if [[ "${attrs[idx]}" =~ ^0\ ([0-7]{1,4})$ ]] && (( (8#${BASH_REMATCH[1]} & ~0644) == 0 )); then
                        printf '%s\n' "- 참고 로그 표본 $shown UID·권한: ${attrs[idx]}"
                    fi
                else
                    printf '%s\n' "- 참고 $shown: ${attrs[idx]}"
                fi
                idx=$((idx+1))
            done
            return 0
        fi
    fi
    if (( $# > 1 )) && [[ -n "$rows" ]]; then
        middle=$(($# / 2))
        linux_stat_batch "${@:1:middle}"
        linux_stat_batch "${@:middle+1}"
    else
        for row in "$@"; do linux_note "$row" '확인 불가'; done
    fi
}

linux_metadata() {
    ref_batch+=("$1")
    if (( ${#ref_batch[@]} >= 100 )); then
        linux_stat_batch "${ref_batch[@]}"
        ref_batch=()
    fi
}

linux_optional_metadata() {
    if [[ -e "$1" || -L "$1" ]]; then linux_metadata "$1"
    else linux_readable "$1" "$1" || :; fi
}

# PAM의 물리 행을 합친 뒤 유형을 비교하고 첫 행 번호를 보존한다.
linux_pam_rows() {
    linux_rows "$1" "$2" '
        {
            first=NR
            while (sub(/\\$/, "")) {
                if ((getline more) <= 0) break
                sub(/\r$/, "", more)
                $0=$0 more
            }
            sub(/#.*/, "")
            kind=tolower($1)
        }
    '"$3"
}

# find가 남긴 Bash %q 표기를 데이터로만 복원한다. 셸 코드로 실행하지 않는다.
linux_log_sample() {
    local encoded="$1" decoded="" prefix
    if [[ "$encoded" == "\$'"*"'" ]]; then
        encoded=${encoded:2:${#encoded}-3}
        printf -v decoded '%b' "$encoded"
    else
        while [[ "$encoded" == *\\* ]]; do
            prefix=${encoded%%\\*}
            encoded=${encoded#*\\}
            decoded+="$prefix${encoded:0:1}"
            encoded=${encoded:1}
        done
        decoded+="$encoded"
    fi
    if [[ "$decoded" == /* && "$decoded" != */../* ]]; then
        ref_sample+=("$decoded")
    fi
}

linux_reference() {
    local ref_id="$1" facts="$2" ref_file ref_rows ref_path ref_label
    local -a ref_batch=()
    # 이름 변환 시 외부 계정 서버를 반복 조회하지 않도록 UID·GID를 사용한다.
    local ref_format='모드 %a 소유자 UID %u 그룹 GID %g 크기 %s 수정 %y' ref_follow=""
    # 제한 계정의 내부 점검은 별도 셸에서 끝나므로 전달된 현황을 우선 재사용한다.
    local ref_running="${linux_runtime_state:-}" ref_ftp="${kinds[0]:-}"
    if [[ "$facts" == *'서비스 상태: 실행 중'* ]]; then ref_running=running; fi
    if [[ "$facts" == *$'- ftp\n- 서비스 상태: 실행 중'* ]]; then ref_ftp=running; fi
    case "$ref_id" in
        U-01)
            linux_rows /etc/pam.d/login pam_securetty.so '
                /(^|[[:space:]\/])pam_securetty[.]so([[:space:]]|$)/ {
                    sub(/pam_securetty[.]so.*/, "pam_securetty.so"); print NR, $0
                }'
            linux_rows /etc/ssh/sshd_config PermitRootLogin '
                tolower($0) ~ /^[[:space:]]*match([[:space:]=]|$)/ {scope=$0}
                tolower($0) ~ /^[[:space:]#]*permitrootlogin([[:space:]=]|$)/ {
                    print NR, (scope ? scope : "global"), $0
                }'
            if linux_readable /etc/securetty 'securetty pts'; then
                linux_rows /etc/securetty pts '/^[[:space:]#]*pts([0-9\/]|[[:space:]]|$)/'
            fi
            ;;
        U-02)
            linux_rows /etc/security/pwquality.conf 'enforce_for_root·minclass' '
                {sub(/#.*/, "")} /^[[:space:]]*(enforce_for_root|minclass)([[:space:]=]|$)/'
            linux_rows /etc/security/pwhistory.conf 'enforce_for_root·file·remember' '
                {sub(/#.*/, "")} /^[[:space:]]*(enforce_for_root|file|remember)([[:space:]=]|$)/'
            if [[ -f "${SCRIPT_DIR:-.}/lib/redhat_limited.sh" && -z "${age_state:-}" ]]; then
                linux_rows /etc/login.defs '사용 기간' '$1 ~ /^PASS_(MIN|MAX)_DAYS$/ {print $1,$2}'
            fi
            ;;
        U-03)
            linux_rows /etc/security/faillock.conf 'unlock_time·silent' '
                {sub(/#.*/, "")} /^[[:space:]]*(unlock_time|silent)([[:space:]=]|$)/'
            linux_pam_rows /etc/pam.d/sshd '잠금 모듈·include' '
                kind=="@include" {print $1,$2; next}
                kind ~ /^-?(auth|account)$/ && tolower($2)=="include" {print $1,$2,$3; next}
                kind ~ /^-?(auth|account)$/ && /pam_(faillock|tally2)[.]so/ {
                    sub(/[.]so.*/, ".so"); print
                }'
            ;;
        U-06)
            local ref_owner="${su_owner_group:-}"
            if [[ -z "$ref_owner" && "$facts" =~ /usr/bin/su:[[:blank:]]모드·UID:GID[[:blank:]][0-7]+[[:blank:]]([0-9]+:[0-9]+) ]]; then
                ref_owner=${BASH_REMATCH[1]}
            fi
            if [[ "$ref_owner" =~ ^[0-9]+:([0-9]+)$ ]]; then
                linux_rows /etc/group 'su 소유 그룹' 'NF==4 && $3==gid {print $1 ":" $3 ":" $4}' -F: -v gid="${BASH_REMATCH[1]}"
            else
                linux_note 'su 소유 그룹' '확인 불가'
            fi
            ;;
        U-09)
            local -x empty_groups=""
            if [[ "${counts:-}" == *$'\n'* ]]; then
                empty_groups="${counts#*$'\n'}"
            elif [[ "$facts" == *'로컬 기본·보조 구성원이 없는 그룹:'* ]]; then
                while IFS= read -r ref_rows; do
                    [[ "$ref_rows" == '  - '* ]] || break
                    printf -v ref_label '%b' "${ref_rows#'  - '}"
                    empty_groups+="${empty_groups:+$'\n'}$ref_label"
                done <<< "${facts#*구성원이 없는 그룹:*$'\n'}"
            fi
            if [[ -n "$empty_groups" ]]; then
                linux_rows /etc/group '구성원 없는 그룹·GID' '
                    BEGIN {n=split(ENVIRON["empty_groups"],a,"\n"); for(i=1;i<=n;i++) selected[a[i]]=1}
                    NF==4 && $1 in selected {print $1 ":" $3}' -F:
            elif [[ "${counts:-}" == *:0 || "$facts" == *'구성원이 없는 그룹: 0개'* ]]; then
                linux_note '구성원 없는 그룹·GID' 없음
            else
                linux_note '구성원 없는 그룹·GID' '확인 불가'
            fi
            ;;
        U-11)
            linux_rows /etc/passwd '계정·UID·홈·셸' '
                NF==7 && $1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ {
                    print $1 ":" $3 ":" $6 ":" $7
                }' -F:
            ;;
        U-13)
            ref_file=/etc/pam.d/common-password
            if [[ -f "${SCRIPT_DIR:-.}/lib/redhat_limited.sh" ]]; then ref_file=/etc/pam.d/system-auth; fi
            linux_pam_rows "$ref_file" 'password 모듈·제어·해시' '
                kind ~ /^-?password$/ {
                    sub(/#.*/, ""); i=2; line=$1 " " $2
                    if ($2 ~ /^\[/) {
                        while (i<NF && $i !~ /\]$/) {i++; line=line " " $i}
                        if ($i !~ /\]$/) {print first,$1,"[제어값 확인 불가]"; next}
                    }
                    i++; line=line " " $i
                    for(i++;i<=NF;i++) if ($i ~ /^(yescrypt|gost_yescrypt|sha256|sha512|md5|bigcrypt|blowfish|des|use_authtok|try_first_pass|use_first_pass|rounds=[0-9]+|remember=[0-9]+)$/) line=line " " $i
                    print first,line
                }'
            ;;
        U-18)
            if [[ -z "${reference_shadow_listing:-}" && "$facts" == *권한* ]]; then
                ref_rows=$(command_exec stat -Lc %g /etc/shadow 2>/dev/null) || ref_rows="확인 불가"
                linux_note "/etc/shadow 소유 그룹 GID" "$ref_rows"
            fi
            ;;
        U-20)
            linux_directory /etc/xinetd.d
            ;;
        U-23|U-25|U-26)
            for ref_path in ${reference_paths[@]+"${reference_paths[@]}"}; do
                linux_metadata "$ref_path"
            done
            ;;
        U-27)
            for ref_file in ${files[@]+"${files[@]}"}; do
                if [[ -L "$ref_file" ]]; then
                    linux_note "$ref_file 신뢰 호스트·계정" '확인 불가 (링크)'
                    continue
                fi
                [[ -e "$ref_file" ]] || continue
                linux_rows "$ref_file" '신뢰 호스트·계정' '
                    {sub(/#.*/, "")}
                    NF && NF<=2 && $1 ~ /^[-+@[:alnum:]_.:]+$/ && $2 ~ /^[-+@[:alnum:]_.]*$/ {print $1,$2}'
            done
            if [[ "${violations:-0}" == 0 && "${CIIP_R_COMMAND_SERVICE_STATE:-}" != INACTIVE ]]; then
                linux_listener tcp '512|513|514'
            fi
            ;;
        U-28)
            if command -v ufw >/dev/null; then linux_query 'ufw 상태·규칙' ufw status numbered; fi
            if command -v firewall-cmd >/dev/null; then
                # 중지된 서비스를 D-Bus로 기동하지 않는다.
                if command_exec systemctl is-active firewalld.service >/dev/null 2>&1; then
                    linux_query 'firewalld 기본 영역' firewall-cmd --list-all
                else
                    linux_note 'firewalld 기본 영역' '확인 불가 (실행 중인지 미확인)'
                fi
            fi
            if [[ "$facts" == *"nftables 실행 규칙: 확인 불가"* ]]; then
                if ref_rows=$(command_exec iptables -V 2>/dev/null); then
                    if [[ "$ref_rows" == *nf_tables* ]]; then
                        linux_query 'iptables filter' iptables -n -L
                    fi
                else
                    linux_note 'iptables filter' '확인 불가'
                fi
            fi
            ;;
        U-30)
            while IFS= read -r ref_rows; do
                [[ "$ref_rows" =~ ^([0-9]+):([0-9]+):([0-7]+|unknown)$ ]] || continue
                ref_file=${reference_umask_files[${BASH_REMATCH[1]}]:-}
                ref_label=${BASH_REMATCH[2]}
                ref_path=${BASH_REMATCH[3]}
                case "$ref_file" in
                    /etc/profile|/etc/csh.login|/etc/csh.cshrc|/etc/login.defs|/etc/vsftpd.conf|/etc/vsftpd/vsftpd.conf)
                        if [[ "$ref_path" == unknown ]]; then
                            linux_rows "$ref_file" "복합 umask $ref_label" '
                                FNR==n && match($0,/(local_)?[Uu][Mm][Aa][Ss][Kk][[:space:]=]+[^;#&|]+/) {
                                    print substr($0,RSTART,RLENGTH)
                                }' -v n="$ref_label"
                        elif [[ "$ref_path" =~ ^[0-7]{1,4}$ ]] && (( (8#$ref_path & 0022) == 0022 )); then
                            linux_note "$ref_file:$ref_label umask" "$ref_path"
                        fi ;;
                esac
            done <<< "${output:-}"
            ;;
        U-31)
            local ref_uid ref_shell ref_seen=false
            ref_follow=-L
            for ref_rows in ${reference_homes[@]+"${reference_homes[@]}"}; do
                IFS=: read -r ref_label ref_uid ref_path ref_shell <<< "$ref_rows"
                [[ "$ref_uid" =~ ^[0-9]+$ && "$ref_path" == /?* ]] || continue
                case "$ref_path" in /nonexistent|/dev/null|/var/empty) continue ;; esac
                case "${ref_shell##*/}" in
                    false|nologin) ;;
                    ''|sh|bash|rbash|dash|ash|ksh|zsh|csh|tcsh|fish|null) continue ;;
                    *) (( 10#$ref_uid > 0 && 10#$ref_uid < 10#${uid_min:-1000} )) || continue ;;
                esac
                [[ -d "$ref_path" ]] || continue
                ref_seen=true
                linux_note "서비스 계정 $ref_label" "$ref_path"
                linux_metadata "$ref_path"
            done
            if [[ "$ref_seen" == false ]]; then
                if [[ -r /etc/passwd ]]; then linux_note '서비스 계정 홈' 없음
                else linux_note '서비스 계정 홈' '확인 불가'; fi
            fi
            ;;
        U-33)
            while IFS= read -r ref_rows; do
                [[ "$ref_rows" == '  - /'* ]] || continue
                printf -v ref_path '%b' "${ref_rows#'  - '}"
                linux_metadata "$ref_path"
                if [[ -L "$ref_path" ]]; then linux_query "$ref_path 링크 대상" readlink "$ref_path"; fi
            done <<< "$facts"
            ;;
        U-37)
            for ref_path in /var/spool/cron /var/spool/cron/crontabs /var/spool/cron/atjobs /var/spool/at; do
                linux_directory "$ref_path"
            done
            linux_optional_metadata /etc/cron.d
            for ref_path in /etc/*cron*; do
                case "$ref_path" in
                    /etc/cron.d|/etc/cron.hourly|/etc/cron.daily|/etc/cron.weekly|/etc/cron.monthly|/etc/crontab|/etc/cron.allow|/etc/cron.deny) continue ;;
                esac
                if [[ -e "$ref_path" || -L "$ref_path" ]]; then linux_metadata "$ref_path"; fi
            done
            ;;
        U-67)
            local -a ref_sample=()
            for ref_rows in ${reference_paths[@]+"${reference_paths[@]}"}; do
                linux_log_sample "$ref_rows"
            done
            if [[ -z "${ref_sample[0]:-}" && -r "${CIIP_REFERENCE_MAIN:-}.text" ]]; then
                while IFS= read -r ref_rows; do
                    [[ "$ref_rows" == "file "* ]] || continue
                    linux_log_sample "${ref_rows#file }"
                    if (( ${#ref_sample[@]} >= 20 )); then break; fi
                done < "$CIIP_REFERENCE_MAIN.text"
            fi
            ref_format='%u %a'
            for ref_path in ${ref_sample[@]+"${ref_sample[@]}"}; do
                linux_metadata "$ref_path"
            done
            ;;
        U-35)
            if [[ "$ref_ftp" == running ]]; then
                linux_listener tcp 21
                linux_ftp_mapping
            fi
            linux_exports '익명 매핑' mapped
            ;;
        U-40)
            # 인용된 공유 경로 안의 #은 주석이 아니다.
            linux_exports '공유 경로·대상·옵션' all
            ;;
        U-45)
            if [[ ! -f "${SCRIPT_DIR:-.}/lib/redhat_limited.sh" ]]; then
                linux_sendmail_version
                linux_version postconf mail_version
                if command -v exim4 >/dev/null; then linux_version exim4 --version
                else linux_version exim --version; fi
            fi
            ;;
        U-46)
            for ref_file in /etc/mail/sendmail.cf /etc/sendmail.cf; do
                linux_rows "$ref_file" PrivacyOptions '
                    {sub(/#.*/, "")}
                    tolower($0) ~ /^[[:space:]]*o[[:space:]]+privacyoptions[[:space:]=]/ || /^Op/'
            done
            ;;
        U-47)
            for ref_file in /etc/mail/sendmail.mc /etc/mail/sendmail.cf /etc/sendmail.mc /etc/sendmail.cf; do
                linux_rows "$ref_file" promiscuous_relay 'tolower($0) ~ /promiscuous_relay/'
            done
            linux_rows /etc/mail/access '릴레이 허용' '
                {sub(/#.*/, "")} NF==2 && toupper($2) ~ /^(RELAY|OK)$/ {print $1,$2}'
            ;;
        U-49) linux_version named -v ;;
        U-54|U-56|U-57)
            local include_count=0
            local -a include_stack=()
            for ref_file in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
                if [[ "$ref_id" == U-56 ]]; then linux_optional_metadata "$ref_file"; fi
                linux_proftpd "$ref_file" "$ref_id"
            done
            if [[ "$ref_id" == U-56 ]]; then
                for ref_file in /etc/ftpd/ftpusers /etc/vsftpd.ftpusers; do
                    linux_optional_metadata "$ref_file"
                done
                local -a ref_lists=(${lists[@]+"${lists[@]}"})
                if [[ -z "${ref_lists[0]:-}" ]]; then
                    # RedHat 제한 계정의 diagnose는 별도 셸에서 실행된다.
                    while IFS= read -r ref_rows; do
                        [[ "$ref_rows" == "- 계정 목록 참고 (/"*"): "* ]] || continue
                        ref_path="${ref_rows#*\(}"
                        ref_path="${ref_path%%\): *}"
                        [[ "$ref_path" =~ ^/[[:alnum:]_./-]+$ ]] || continue
                        ref_lists+=("$ref_path")
                    done <<< "$facts"
                    if [[ -z "${ref_lists[0]:-}" ]]; then
                        ref_lists=(/etc/vsftpd.user_list /etc/vsftpd/user_list /etc/ftpusers /etc/vsftpd/ftpusers)
                    fi
                fi
                for ref_file in "${ref_lists[@]}" /etc/ftpd/ftpusers /etc/vsftpd.ftpusers; do
                    [[ "$ref_file" == /* && "$ref_file" != */../* ]] || continue
                    case "$ref_file" in /proc/*|/sys/*|/dev/*) continue ;; esac
                    linux_rows "$ref_file" '접근 제어 계정' '
                        {sub(/#.*/, "")} NF==1 && $1 ~ /^[[:alnum:]_.@-]+[$]?$/ {print $1}'
                done
            fi
            ;;
        U-59|U-61)
            if [[ -z "${reference_snmpd_files[0]:-}" ]]; then
                if [[ "$ref_id" == U-59 ]]; then ref_label='v3 보안 수준·범위'
                else ref_label='뷰·그룹·접근 범위'; fi
                linux_note "SNMP $ref_label" '확인 불가 (설정 파일 목록 미확인)'
            fi
            for ref_file in ${reference_snmpd_files[@]+"${reference_snmpd_files[@]}"}; do
                if [[ "$ref_id" == U-59 ]]; then
                    linux_rows "$ref_file" 'v3 보안 수준·범위' '
                        {sub(/#.*/, "")}
                        tolower($1) ~ /^(ro|rw)user$/ {print}'
                else
                    linux_snmp_access_notes "$ref_file"
                fi
            done
            ;;
        U-62)
            for ref_file in /etc/motd /etc/issue /etc/issue.net; do
                linux_rows "$ref_file" '경고 문구 발췌' '
                    !NF {next}
                    tolower($0) ~ /password|passwd|pwd|secret|token|비밀번호|암호/ {omitted=1; next}
                    ++n>4 {omitted=1; next}
                    length($0)>160 {
                        last=160
                        while (last && substr($0,last+1,1) ~ /[\200-\277]/) last--
                        print substr($0,1,last) " (생략)"
                        next
                    }
                    {print}
                    END {if (omitted || filtered) print "생략"}'
            done
            ;;
    esac
    linux_stat_batch ${ref_batch[@]+"${ref_batch[@]}"}
    case "$ref_id" in
        U-62)
            linux_listener tcp '21|22|23|25|53|465|587|990'
            linux_listener udp 53 ;;
        U-34) linux_listener tcp 79 ;;
        U-36) linux_listener tcp '512|513|514' ;;
        U-38) linux_listener 'tcp|udp' '7|9|13|19|37' ;;
        U-44) linux_listener udp '69|517|518' ;;
        U-52) linux_listener tcp 23 ;;
        U-54) linux_listener tcp '21|990' ;;
        U-45|U-46|U-47|U-48)
            if [[ "$ref_running" == running ]]; then linux_listener tcp 25; fi ;;
        U-53|U-55|U-56|U-57)
            if [[ "$ref_running" == running ]]; then linux_listener tcp 21; fi ;;
        U-58)
            if [[ "${udp_ports:-}" != 0 ]]; then linux_listener udp 161; fi ;;
        U-59|U-60|U-61)
            if [[ "$ref_running" == running ]]; then linux_listener udp 161; fi ;;
    esac
    return 0
}

# 커뮤니티 필드는 awk 안에서 버린다. 경계가 불명확하면 뒷부분도 출력하지 않는다.
linux_snmp_access_notes() {
    linux_rows "$1" '뷰·그룹·접근 범위' '
        function scope(line,    q,n,a,src,detail) {
            sub(/^[[:space:]]*[^[:space:]]+[[:space:]]*/, "", line)
            q=substr(line,1,1)
            if (q=="\"" || q==sprintf("%c",39)) {
                line=substr(line,2)
                n=index(line,q)
                if (n<2 || index(substr(line,1,n-1),"\\") ||
                    substr(line,n+1,1) !~ /^([[:space:]]|$)/) return "확인 불가"
                line=substr(line,n+1)
            } else {
                if (line ~ /^[-#]/ || !match(line,/^[^[:space:]]+/)) return "확인 불가"
                if (substr(line,1,RLENGTH) ~ /["\\]/ ||
                    index(substr(line,1,RLENGTH),sprintf("%c",39))) return "확인 불가"
                line=substr(line,RLENGTH+1)
            }
            sub(/#.*/, "", line)
            n=split(line,a," ")
            if (!n) return "출발지 미지정"
            src=a[1]
            if (src !~ /^([a-zA-Z0-9_:.-]+|\[[a-fA-F0-9:.]+\])(\/[0-9.]+)?$/ || src ~ /^-/) return "확인 불가"
            if (n==2 && a[2] ~ /^\.?[0-9]+(\.[0-9]+)*$/) detail=", OID " a[2]
            else if (n==3 && a[2]=="-V" && a[3] ~ /^[a-zA-Z0-9_.-]+$/) detail=", 뷰 " a[3]
            else if (n>1) return "확인 불가"
            return "출발지 " src detail
        }
        tolower($1) ~ /^(ro|rw)community6?$/ {
            print NR "행 " $1 ", " scope($0)
            next
        }
        {sub(/#.*/, "")}
        tolower($1) ~ /^(view|group|access)$/ {print}' -v snmp_acl=1
}

linux_directory() {
    local folder="$1" child
    linux_optional_metadata "$folder"
    [[ -d "$folder" ]] || return 0
    if [[ ! -r "$folder" || ! -x "$folder" ]]; then
        linux_note "$folder 목록" "확인 불가"
        return 0
    fi
    for child in "$folder"/* "$folder"/.[!.]* "$folder"/..?*; do
        if [[ -f "$child" || -L "$child" ]]; then linux_metadata "$child"; fi
    done
}

linux_query() {
    local label="$1" rows
    shift
    rows=$(command_exec "$@" 2>/dev/null) || rows="확인 불가"
    linux_note "$label" "$rows"
}

# 원본 출력에도 무관한 소켓이나 프로세스 인수를 담지 않는다.
linux_filtered_command() (
    set -o pipefail
    local program="$1"
    shift
    "$@" 2>/dev/null | awk "$program"
)

linux_filtered() {
    local label="$1" program="$2" arg display="" rows
    shift 2
    for arg in "$@"; do display+="$(command_quote "$arg") "; done
    display+="| awk $(command_quote "$program")"
    rows=$(command_pipeline "$display" linux_filtered_command "$program" "$@") || rows='확인 불가'
    linux_note "$label" "$rows"
}

linux_listener() {
    local protocol="$1" ports="$2"
    if ! command -v ss >/dev/null && command -v netstat >/dev/null; then
        linux_filtered "$protocol $ports 수신 주소·프로세스(PID)" '
            $1 ~ /^('"$protocol"')6?$/ && $4 ~ /:('"$ports"')$/ {
                print $1,$4,($NF=="-" ? "프로세스 확인 불가" : $NF)
            }' netstat -lntup
        return 0
    fi
    linux_filtered "$protocol $ports 수신 주소·프로세스(PID)" '
        NF && ($1 !~ /^(tcp|udp)6?$/ || $5 !~ /:[0-9]+$/) {bad=1; next}
        $1 ~ /^('"$protocol"')6?$/ && $5 ~ /:('"$ports"')$/ {
            print $1,$5, (NF>6 ? substr($0,index($0,$7)) : "프로세스 확인 불가")
        }
        END {if(bad) exit 2}' ss -H -tulnp
}

linux_version() {
    linux_filtered "$1 실행본 버전" '
        !seen && /[0-9][.][0-9]/ && match($0,/[0-9]+[.][0-9]+[.0-9a-zA-Z_+-]*/) {
            print substr($0,RSTART,RLENGTH); seen=1
        }
        END {if(!seen) exit 2}' "$@"
}

# 판정용 프로세스 기록에서 확인한 서버의 익명 사용자만 대조한다.
linux_ftp_mapping() {
    local row pro=false pure=false file include_count=0
    local -a include_stack=()
    [[ -r "${CIIP_REFERENCE_MAIN:-}.text" ]] || return 0
    while IFS= read -r row; do
        case "$row" in
            /proc/[0-9]*/comm:\ proftpd|/proc/[0-9]*/comm:\ in.proftpd) pro=true ;;
            /proc/[0-9]*/comm:\ pure-ftpd) pure=true ;;
        esac
    done < "$CIIP_REFERENCE_MAIN.text"
    if [[ "$pro" == true ]]; then
        for file in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
            if [[ -f "$file" ]]; then linux_proftpd "$file" U-35; fi
        done
    fi
    if [[ "$pure" == true && -f /etc/pure-ftpd/conf/NoAnonymous ]]; then
        if row=$(command_exec awk 'NR==1 && NF==1 && $1=="0" {print "enabled"}' /etc/pure-ftpd/conf/NoAnonymous 2>/dev/null) &&
           [[ "$row" == enabled ]]; then
            linux_ftp_account ftp
        fi
    fi
}

linux_ftp_account() {
    linux_rows /etc/passwd 'FTP 매핑 계정' '
        NF==7 && $1==account {print $1 ":" $3 ":" $6 ":" $7}' -F: -v account="$1"
}

# Include는 상위 범위를 물려받는다. 같은 파일도 가상 호스트별로 다시
# 포함될 수 있으므로 현재 탐색 경로의 순환만 차단한다.
linux_proftpd() {
    local conf="$1" item="$2" depth="${3:-0}" inherited="${4:-}" label rows
    local tag value scope entry candidate parent found matched
    local IFS=''
    case "$item" in
        U-54) label='ProFTPD TLS' ;;
        U-56) label='Limit LOGIN' ;;
        U-57) label=RootLogin ;;
        U-35) label='익명 User' ;;
    esac
    label="$conf $label"
    linux_readable "$conf" "$label" || return 0
    if [[ "$conf" -ef /etc/shadow || "$conf" -ef /etc/gshadow ]]; then
        linux_note "$label" '확인 불가 (보호 파일)'
        return 0
    fi
    for parent in ${include_stack[@]+"${include_stack[@]}"}; do
        if [[ "$parent" -ef "$conf" ]]; then
            linux_note "$conf Include" '확인 불가 (순환)'
            return 0
        fi
    done
    local -a include_stack=(${include_stack[@]+"${include_stack[@]}"} "$conf")
    if ! rows=$(command_exec LC_ALL=C awk -v item="$item" -v inherited="$inherited" '
        {
            sub(/#.*/, ""); sub(/\r$/, ""); gsub(/\t/, " ")
            if ($0 ~ /:\/\// || tolower($0) ~ /(password|passwd|pwd|secret|token)[[:space:]]*=/) next
            key=tolower($1)
            if (key ~ /^<(virtualhost|ifmodule|global|anonymous|limit)(>|$)/) {
                ctx[++d]=$0; next
            }
            if (key ~ /^<\/(virtualhost|ifmodule|global|anonymous|limit)>/ && d) {d--; next}
            scope=inherited
            for(i=1;i<=d;i++) scope=scope ctx[i] " "
            if (key=="include") {
                gsub(/"/, "")
                if (NF==2 && $2 ~ /^[a-zA-Z0-9_./*-]+$/) print "include\t" $2 "\t" scope
                else print "unsupported"
                next
            }
            if (item=="U-35" && tolower(scope) ~ /<anonymous[ >]/ &&
                key=="user" && $2 ~ /^[a-zA-Z0-9_.-]+$/) print "account\t" $2
            if ((item=="U-54" && (key ~ /^(tlsengine|tlsrequired|tlsprotocol)$/ ||
                (key=="loadmodule" && tolower($2) ~ /mod_tls[.]/))) ||
                (item=="U-56" && tolower(scope) ~ /<limit ([^>]* )?login[ >]/ &&
                key ~ /^(allowuser|denyuser|allowgroup|denygroup)$/) ||
                (item=="U-57" && key=="rootlogin"))
                print "row\t" NR " " scope (item=="U-57" ? $1 " " $2 : $0)
        }' "$conf" 2>/dev/null); then
        linux_note "$label" '확인 불가'
        return 0
    fi
    found=false
    while IFS=$'\t' read -r tag value scope; do
        case "$tag" in
            row) linux_note "$label" "$value"; found=true ;;
            account) linux_ftp_account "$value"; found=true ;;
            unsupported) linux_note "$conf Include" '확인 불가 (경로 형식)' ;;
            include)
                if (( depth >= 5 )); then
                    linux_note "$conf Include" '확인 불가 (깊이 5 제한)'
                    continue
                fi
                entry="$value"
                [[ "$entry" == /* ]] || entry="${conf%/*}/$entry"
                if (( include_count >= 50 )); then
                    linux_note "$conf Include" '확인 불가 (파일 50개 제한)'
                    continue
                fi
                if [[ -d "$entry" ]]; then entry="$entry/*"; fi
                matched=false
                # 경로 문자는 위에서 제한했다. 디렉터리 이름의 공백은 분리하지 않는다.
                for candidate in $entry; do
                    if (( include_count >= 50 )); then
                        linux_note "$conf Include" '확인 불가 (파일 50개 제한)'
                        break
                    fi
                    [[ -f "$candidate" ]] || continue
                    matched=true
                    include_count=$((include_count+1))
                    linux_proftpd "$candidate" "$item" "$((depth+1))" "$scope"
                done
                if [[ "$matched" == false && "$include_count" -lt 50 ]]; then
                    linux_note "$entry Include" '확인 불가 (대상 없음 또는 접근 제한)'
                fi ;;
        esac
    done <<< "$rows"
    if [[ "$found" == false && "$item" != U-35 ]]; then linux_note "$label" 없음; fi
}

linux_exports() {
    linux_rows /etc/exports "$1" '
        function emit() {
            if (line ~ /[^[:space:]]/ && (scope=="all" || line ~ /anon(uid|gid)[[:space:]]*=/)) print line
            line=""
        }
        {
            quoted=0
            for (i=1; i<=length($0); i++) {
                ch=substr($0,i,1)
                if (ch=="\\") {i++; continue}
                if (ch=="\"") quoted=!quoted
                if (ch=="#" && !quoted) {$0=substr($0,1,i-1); break}
            }
            if (sub(/\\$/, "")) {line=line $0; next}
            line=line $0; emit()
        }
        END {emit()}' -v scope="$2"
}

# sendmail 호환 도구의 주소 검증 모드는 메일을 만들 수 있으므로 실행하지 않는다.
# 실행 파일 안에서 제품명이 명시된 버전 표식만 확인한다.
linux_sendmail_version() {
    local binary
    if binary=$(type -P sendmail) && [[ "$binary" == /* && -f "$binary" && -r "$binary" ]]; then
        linux_filtered 'Sendmail 실행 파일 버전 표식' '
            match(tolower($0),/sendmail[[:space:]]+(version[[:space:]]+)?[0-9]+[.][0-9]+[.0-9a-zA-Z_+-]*/) {
                v=substr($0,RSTART,RLENGTH); sub(/^.*[[:space:]]/, "", v)
                if (!seen[v]++) print v
                found=1
            }
            END {if (!found) exit 2}' strings "$binary"
    else
        linux_note 'Sendmail 실행 파일 버전 표식' '확인 불가'
    fi
}
