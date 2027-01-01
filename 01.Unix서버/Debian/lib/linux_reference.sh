#!/bin/bash
# 판정 완료 뒤 별도 셸에서만 호출한다. 읽은 값은 가리지 않고 원문으로 남긴다.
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
    rows=$(command_exec LC_ALL=C awk "$@" '
        {sub(/\r$/, "")}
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
    command_read_files "$1"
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

# 승인 대조의 성공 여부와 관계없이 읽은 목록을 참고 기록에 한 번만 남긴다.
linux_approval_record() {
    local field="$1" file="${approved:-}"
    [[ -n "$file" && -f "$file" && -r "$file" ]] || return 0
    command_pipeline "제출·입력 자료 원문 [$field]" cat -- "$file" >/dev/null ||
        linux_note "$field 승인 목록" "확인 불가"
}

# 판정에 센 계정 행의 원문을 남긴다.
linux_account_record() {
    local file
    for file in "$@"; do
        linux_readable "$file" "$file 전체" || continue
        if declare -F ciip_account_record >/dev/null; then ciip_account_record "$file"
        else command_exec cat -- "$file" >/dev/null || linux_note "$file 전체" "확인 불가"; fi
    done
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
        U-07) linux_approval_record CIIP_UNIX_APPROVED_LOCAL_ACCOUNTS ;;
        U-09) linux_approval_record CIIP_UNIX_APPROVED_LOCAL_GROUPS ;;
        U-45)
            if [[ -f "${SCRIPT_DIR:-.}/lib/redhat_limited.sh" ]]; then
                linux_approval_record CIIP_REDHAT_APPROVED_MTA_VERSIONS
            else
                linux_approval_record CIIP_DEBIAN_APPROVED_MTA_VERSIONS
            fi ;;
    esac
    case "$ref_id" in
        U-01)
            linux_rows /etc/pam.d/login pam_securetty.so '
                /(^|[[:space:]\/])pam_securetty[.]so([[:space:]]|$)/ {print NR, $0}'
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
            linux_account_record /etc/passwd /etc/shadow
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
                kind ~ /^-?(auth|account)$/ && tolower($2) ~ /^(include|substack)$/ {print $1,$2,$3; next}
                kind ~ /^-?(auth|account)$/ && /pam_(faillock|tally2)[.]so/'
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
            linux_account_record /etc/shadow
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
                    for(i++;i<=NF;i++) line=line " " $i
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
                    /etc/profile|/etc/csh.login|/etc/csh.cshrc|/etc/login.defs)
                        if [[ "$ref_path" == unknown ]]; then
                            linux_rows "$ref_file" "복합 umask $ref_label" '
                                FNR==n && match($0,/[Uu][Mm][Aa][Ss][Kk][[:space:]=]+[^;#&|]+/) {
                                    print substr($0,RSTART,RLENGTH)
                                }' -v n="$ref_label"
                        elif [[ "$ref_path" =~ ^[0-7]{1,4}$ ]] && (( (8#$ref_path & 0022) == 0022 )); then
                            linux_note "$ref_file:$ref_label umask" "$ref_path"
                        fi ;;
                esac
            done <<< "${output:-}"
            ;;
        U-31)
            local ref_uid ref_shell ref_seen=false ref_homes=$'\n'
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
                # Accounts can share a home; its attributes are shown once.
                [[ "$ref_homes" != *$'\n'"$ref_path"$'\n'* ]] || continue
                ref_homes+="$ref_path"$'\n'
                linux_metadata "$ref_path"
            done
            if [[ "$ref_seen" == false ]]; then
                if [[ -f /etc/passwd && -r /etc/passwd ]]; then linux_note '서비스 계정 홈' 없음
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
            if [[ -z "${ref_sample[0]:-}" && -f "${CIIP_REFERENCE_MAIN:-}.text" && -r "${CIIP_REFERENCE_MAIN:-}.text" ]]; then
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
                        {sub(/#.*/, "")} NF {print}'
                done
            fi
            ;;
        U-59|U-61)
            if [[ -z "${reference_snmpd_files[0]:-}" ]]; then
                if [[ "$ref_id" == U-59 ]]; then ref_label='v3 보안 수준·범위'
                else ref_label='뷰·그룹·접근 범위'; fi
                linux_note "SNMP $ref_label" '확인 불가 (설정 파일 목록 미확인)'
            fi
            # 접근 범위는 linux_system_notes에서 행 번호와 함께 한 번만 기록한다.
            if [[ "$ref_id" == U-59 ]]; then
                for ref_file in ${reference_snmpd_files[@]+"${reference_snmpd_files[@]}"}; do
                    linux_rows "$ref_file" 'v3 보안 수준·범위' '
                        {sub(/#.*/, "")}
                        tolower($1) ~ /^(ro|rw)user$/ {print}'
                done
            fi
            ;;
        U-62)
            for ref_file in /etc/motd /etc/issue /etc/issue.net; do
                linux_rows "$ref_file" '경고 문구' 'NF {print}'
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
    linux_extra "$ref_id" || linux_note "추가 자료" "확인 불가"
    return 0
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
    [[ -f "${CIIP_REFERENCE_MAIN:-}.text" && -r "${CIIP_REFERENCE_MAIN:-}.text" ]] || return 0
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
    if [[ "$pure" == true && -f /etc/pure-ftpd/conf/NoAnonymous && -r /etc/pure-ftpd/conf/NoAnonymous ]]; then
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

# 전체 행은 참고용 명령 기록에만 남기고 현황은 조회별로 20행까지 표시한다.
linux_preview() {
    local title="$1" data="$2" row first="" count=0
    if [[ -z "$data" ]]; then linux_note "$title" 없음; return 0; fi
    while IFS= read -r row; do
        count=$((count+1))
        if (( count <= 20 )); then first+="${first:+$'\n'}$row"; fi
    done <<< "$data"
    if (( count > 20 )); then title+=" (총 $count건, 앞 20건 표시, 나머지 생략)"; fi
    linux_note "$title" "$first"
}

linux_sample() {
    local title="$1" data
    shift
    data=$(command_exec "$@" 2>/dev/null) || data='확인 불가'
    linux_preview "$title" "$data"
}

linux_config_lines() {
    local file="$1" title="$1 $2" pattern="$3" after="${4:-0}"
    linux_readable "$file" "$title" || return 0
    linux_sample "$title" LC_ALL=C awk -v re="$pattern" -v more="$after" '
        { sub(/\r$/, ""); line=tolower($0) }
        line ~ re {last=NR+more}
        NR<=last && NF {print NR, $0}
    ' "$file"
}

linux_extra() {
    local id="$1" f row data name home shell uid mode
    local lead='^[[:space:]#]*' end='([[:space:]=]|$)'
    case "$id" in
        U-02|U-03)
            for f in /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/{system,password}-auth-ac /etc/pam.d/common-{auth,account,password} /etc/pam.d/passwd; do
                linux_config_lines "$f" 'PAM 설정·주석' "${lead}-?(auth|account|password)[[:space:]]"
            done
            if [[ "$id" == U-02 ]]; then
                linux_config_lines /etc/login.defs '암호 기간·길이' "${lead}pass_(min_len|min_days|max_days|warn_age)$end"
                linux_config_lines /etc/security/pwquality.conf '품질 설정·주석' "${lead}(minlen|[ludo]credit|minclass|difok|enforce_for_root|maxrepeat|maxclassrepeat|maxsequence|dictcheck|usercheck|retry)$end"
                linux_config_lines /etc/security/pwhistory.conf '이력 설정·주석' "${lead}(remember|enforce_for_root|retry|file|debug|local_users_only)$end"
            else
                linux_config_lines /etc/security/faillock.conf '잠금 설정·주석' "${lead}(deny|fail_interval|unlock_time|root_unlock_time|even_deny_root|silent|audit|local_users_only|dir)$end"
                if command -v authselect >/dev/null; then
                    if data=$(command_exec authselect current 2>/dev/null); then
                        if [[ "$data" =~ (^|[[:space:]])with-faillock([[:space:]]|$) ]]; then row=사용
                        else row=미사용; fi
                    else row='확인 불가'; fi
                else row='명령 없음'; fi
                linux_note 'authselect with-faillock' "$row"
            fi ;;
        U-04|U-13)
            if linux_readable /etc/passwd 'passwd x 계정 수'; then
                linux_sample 'passwd x 계정 수' awk -F: '$2=="x"{n++} END{print n+0}' /etc/passwd
            fi
            if [[ "$id" == U-13 ]]; then linux_config_lines /etc/login.defs ENCRYPT_METHOD "${lead}encrypt_method$end"; fi ;;
        U-06)
            linux_config_lines /etc/pam.d/su pam_wheel 'pam_wheel[.]so'
            if linux_readable /etc/pam.d/su 'pam_wheel 허용 그룹·구성원' &&
               linux_readable /etc/group 'pam_wheel 허용 그룹·구성원'; then
                linux_sample 'pam_wheel 허용 그룹·구성원' awk '
                    FILENAME==ARGV[1] {
                        sub(/#.*/,"")
                        if (/pam_wheel[.]so/) {
                            g="wheel"
                            for(i=1;i<=NF;i++) if ($i~/^group=/) g=substr($i,7)
                            want[g]=1
                        }
                        next
                    }
                    {split($0,a,":"); if(a[1] in want) print a[1] ":" a[4]}
                ' /etc/pam.d/su /etc/group
            fi ;;
        U-12)
            linux_note '실행 셸 TMOUT·autologout' "TMOUT=${TMOUT-미설정}, autologout=${autologout-미설정}"
            for f in /etc/csh.login /etc/csh.cshrc; do linux_config_lines "$f" autologout 'autologout'; done
            linux_config_lines /etc/profile 'export TMOUT' 'export[[:space:]].*tmout' ;;
        U-14)
            linux_note '실행 계정 PATH' "${U14_SESSION_PATH-${PATH-미설정}}"
            # 점검기가 만든 CIIP_ 변수는 서버 값이 아니어서 뺀다.
            linux_subset '점검을 실행한 셸의 환경 변수' '!/^CIIP_/' env ;;
    esac
    case "$id" in
        U-15|U-25|U-33) linux_mount_notes "$id" ;;
    esac
    linux_extra_files "$id"
    linux_service_files "$id"
    linux_daemon_files "$id"
    linux_system_notes "$id"
    linux_service_table "$id"
}

linux_service_table() {
    local service="" ports="" protocol=tcp
    case "$1" in
        U-34) service=finger; ports=79 ;;
        U-35|U-53|U-54|U-55|U-56|U-57) service=ftp ;;
        U-36) service='login|shell|exec'; ports='512|513|514' ;;
        U-38) service='echo|discard|daytime|chargen'; ports='7|9|13|19'; protocol='tcp|udp' ;;
        U-44) service='tftp|talk|ntalk'; ports='69|517|518'; protocol='tcp|udp' ;;
        U-45|U-46|U-47|U-48) service=smtp ;;
        U-27) service='login|shell|exec' ;;
        U-01|U-52|U-62) service=telnet; ports=23 ;;
    esac
    if [[ -n "$service" ]]; then
        linux_config_lines /etc/services "$service 포트" "^[[:space:]]*($service)[[:space:]]+[0-9]+/($protocol)([[:space:]]|$)"
    fi
    if [[ -n "$ports" ]]; then
        if command -v netstat >/dev/null; then
            linux_subset "$service 연결" '$1~/^(tcp|udp)6?$/ && ($4~/:('"$ports"')$/ || $5~/:('"$ports"')$/)' netstat -antu
        else
            linux_subset "$service 연결" '$1~/^(tcp|udp)6?$/ && ($5~/:('"$ports"')$/ || $6~/:('"$ports"')$/)' ss -H -antu
        fi
    fi
}

# ls -b는 경로의 줄바꿈을 이스케이프한다. 사라진 항목이 있어도 다른 경로와 섞지 않는다.
linux_details() {
    local title="$1" f data="" block parent
    local -a paths_extra=()
    shift
    for f in "$@"; do
        if [[ -e "$f" || -L "$f" ]]; then
            paths_extra+=("$f")
        elif [[ "$f" != *'*'* ]]; then
            parent=${f%/*}
            while [[ "$parent" == /* && ! -e "$parent" && ! -L "$parent" ]]; do parent=${parent%/*}; done
            if [[ -x "${parent:-/}" && -d "${parent:-/}" ]]; then data+="${data:+$'\n'}$f 없음"
            else data+="${data:+$'\n'}$f 확인 불가"; fi
        fi
    done
    while (( ${#paths_extra[@]} )); do
        if ! block=$(command_exec ls -ldb "${paths_extra[@]:0:100}" 2>/dev/null); then
            block+="${block:+$'\n'}일부 확인 불가"
        fi
        data+="${data:+$'\n'}$block"
        paths_extra=("${paths_extra[@]:100}")
    done
    linux_preview "$title" "$data"
}

linux_extra_files() {
    local f g row home uid shell data="" title='소유자·그룹·권한·크기·수정 시각'
    local -a selected=()
    case "$1" in
        U-15) linux_local_owners ;;
        U-16) linux_details "$title" /etc/passwd ;;
        U-17)
            for f in ${reference_startup_paths[@]+"${reference_startup_paths[@]}"}; do
                [[ -d "$f" ]] || continue
                selected+=("$f")
            done
            if (( ${#selected[@]} )); then
                linux_sample "시작 파일 $title" find -H "${selected[@]}" -xdev -exec ls -ldb '{}' +
            else linux_note '시작 파일 속성' '대상 디렉터리 없음'; fi ;;
        U-18) linux_details "$title" /etc/shadow ;;
        U-19) linux_details "$title" /etc/hosts ;;
        U-20)
            linux_details "$title" /etc/inetd.conf /etc/xinetd.conf /etc/systemd/system.conf
            for f in /etc/systemd/* /etc/systemd/.[!.]*; do
                selected+=("$f")
                if [[ -d "$f" && ! -L "$f" ]]; then selected+=("$f"/* "$f"/.[!.]*); fi
            done
            linux_details "systemd 하위 $title" "${selected[@]}" ;;
        U-21) linux_details "$title" /etc/syslog.conf /etc/rsyslog.conf ;;
        U-22) linux_details "$title" /etc/services ;;
        U-23)
            for f in ${reference_paths[@]+"${reference_paths[@]}"}; do
                case "${f##*/}" in
                    dump|restore|unix_chkpwd|at|lpq|lpr|lprm|newgrp|lpc|traceroute*)
                        ciip_display_name row "$f"
                        data+="${data:+$'\n'}$row" ;;
                esac
            done
            linux_preview '부록 해당 특수 권한 파일' "$data" ;;
        U-24)
            selected=(/etc/profile /etc/environment /etc/bashrc /etc/bash.bashrc /etc/csh.login /etc/csh.cshrc /etc/profile.d/*.sh)
            if [[ -f /etc/passwd && -r /etc/passwd ]] && data=$(command_exec awk -F: 'NF==7 && $6~/^\// && !seen[$6]++ {print $6}' /etc/passwd 2>/dev/null); then
                while IFS= read -r home; do
                    [[ "$home" == /* && "$home" != / && -d "$home" && ! -L "$home" ]] || continue
                    for g in .history .sh_history .bash_history .dtprofile ${env_files[@]+"${env_files[@]}"}; do
                        if [[ -e "$home/$g" || -L "$home/$g" ]]; then selected+=("$home/$g"); fi
                    done
                done <<< "$data"
            else linux_note '홈 목록' '확인 불가'; fi
            linux_details "환경·이력 파일 $title" "${selected[@]}"
            linux_details "루트 바로 아래 $title" /{.profile,.bashrc,.bash_profile,.bash_login,.bash_logout,.zshrc,.zprofile,.zshenv,.zlogin,.zlogout,.cshrc,.login,.logout,.tcshrc,.kshrc,.env,.exrc,.netrc} ;;
        U-26)
            for f in /dev/shm /dev/mqueue; do
                if [[ -d "$f" ]]; then
                    linux_sample "$f 일반 파일" find "$f" -xdev -type f -exec ls -ldb '{}' +
                else linux_readable "$f" "$f" || :; fi
            done ;;
        U-27)
            for f in ${files[@]+"${files[@]}"}; do
                if [[ -L "$f" ]]; then
                    linux_rows "$f" '링크 대상 신뢰 호스트·계정' '
                        NF && NF<=2 && $1~/^[-+@[:alnum:]_.:]+$/ && $2~/^[-+@[:alnum:]_.]*$/ {print $1,$2}'
                fi
                if [[ -e "$f" || -L "$f" ]]; then selected+=("$f"); fi
            done
            linux_details "신뢰 파일·링크 $title" ${selected[@]+"${selected[@]}"} ;;
        U-29) linux_details "$title" /etc/hosts.lpd ;;
    esac
}

linux_service_files() {
    local code="$1" f row data home user uid shell procs="" pattern
    local -a homes_extra=()
    case "$code" in
        U-30)
            local -a umask_seen=()
            local candidate_file
            for f in /etc/profile /etc/csh.login /etc/csh.cshrc /etc/login.defs /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd.conf /etc/proftpd/proftpd.conf /etc/*/{vsftpd,proftpd}.conf /etc/*/*/{vsftpd,proftpd}.conf ${reference_umask_files[@]+"${reference_umask_files[@]}"}; do
                case "$f" in *'*'*) continue ;; esac
                for candidate_file in ${umask_seen[@]+"${umask_seen[@]}"}; do
                    [[ "$f" != "$candidate_file" ]] || continue 2
                done
                umask_seen+=("$f")
                case "$f" in
                    /etc/profile|/etc/csh.login|/etc/csh.cshrc|/etc/login.defs) ;;
                    */.profile) linux_config_lines "$f" 'TMOUT·UMASK' 'tmout|umask'; continue ;;
                esac
                linux_readable "$f" "$f umask" || continue
                linux_sample "$f umask 전후" awk '
                    tolower($0)~/umask/ {
                        if (prev!="" && NR-1>shown) print NR-1,prev
                        last=NR+1
                    }
                    NR<=last {print NR,$0;shown=NR}
                    {prev=$0}
                ' "$f"
            done ;;
        U-31)
            local homes_seen=$'\n'
            for row in ${reference_homes[@]+"${reference_homes[@]}"}; do
                IFS=: read -r user uid home shell <<< "$row"
                if [[ "$home" == /?* && -d "$home" && "$homes_seen" != *$'\n'"$home"$'\n'* ]]; then
                    homes_extra+=("$home"); homes_seen+="$home"$'\n'
                fi
            done
            linux_details '계정 홈 소유자·그룹·수정 시각' ${homes_extra[@]+"${homes_extra[@]}"} ;;
        U-32)
            if [[ -f /etc/passwd && -r /etc/passwd ]] && data=$(command_exec awk -F: 'NF==7 && $7~/\/(false|nologin)$/ {print $1 ":" $6}' /etc/passwd 2>/dev/null); then
                while IFS=: read -r user home; do
                    [[ -n "$user" ]] || continue
                    if [[ -z "$home" || ! -d "$home" ]]; then
                        linux_note 'nologin·false 홈 없음 또는 접근 불가' "$user: $home"
                    fi
                done <<< "$data"
            else linux_note 'nologin·false 홈' '확인 불가'; fi ;;
        U-35)
            linux_config_lines /etc/samba/smb.conf 'guest ok' 'guest[[:space:]]+ok'
            procs='nfsd|smbd' ;;
        U-36) linux_details 'xinetd 등록 파일' /etc/xinetd.d/{rlogin,rsh,rexec} ;;
        U-37)
            linux_details 'cron·at 파일 속성' /usr/bin/{crontab,at,atq,atrm,batch} /etc/{cron,at}.{allow,deny} /etc/{anacrontab,crontab}
            linux_details 'cron·at 작업 폴더' /etc/cron.{d,hourly,daily,weekly,monthly,yearly}{,/*,/.[!.]*} /var/spool/{cron,cron/crontabs,cron/atjobs,at}{,/*} ;;
        U-39) procs='nfsd|statd|rpc[.]statd|lockd|rpc[.]lockd' ;;
        U-40) procs=nfsd; linux_details 'exports 속성' /etc/exports ;;
        U-41) procs=automount ;;
        U-42)
            procs='rpc.*'
            linux_sample 'RPC 서비스 적재·활성 상태' systemctl list-units --all --plain --no-legend --type=service,socket 'rpc*' 'portmap*' 'nfs-server*' 'nfs-kernel-server*' 'nfs-mountd*' 'rstat*' 'rusers*' 'rquota*' 'rwall*' 'spray*' 'rexd*' 'cmsd*' 'ttdbserver*' 'ypupdated*' 'pcnfs*' ;;
        U-43) procs='yp.*|nis.*|rpc[.]nisd' ;;
        U-45|U-46|U-47|U-62) procs='sendmail.*|postfix.*|master|exim[0-9]*' ;;
        U-50|U-51) procs=named ;;
        U-66) procs='rsyslogd|syslogd|syslog-ng' ;;
    esac
    if [[ -n "$procs" ]]; then
        linux_subset '서비스 프로세스 (사용자 PID PPID 시작 시각 이름 전체 인수)' '$9~/^('"$procs"')$/' ps -ww -eo user=,pid=,ppid=,lstart=,comm=,args=
    fi
}

linux_subset() {
    local title="$1" program="$2" display="" arg data
    shift 2
    for arg in "$@"; do display+="$(command_quote "$arg") "; done
    display+="| awk $(command_quote "$program")"
    data=$(command_pipeline "$display" linux_filtered_command "$program" "$@") || data='확인 불가'
    linux_preview "$title" "$data"
}

linux_daemon_files() {
    local code="$1" f name path expr
    case "$code" in
        U-46)
            for name in postsuper exiqgrep; do
                if path=$(type -P "$name"); then linux_details "$name 소유자·그룹" "$path"
                else linux_note "$name 소유자·그룹" '명령 없음'; fi
            done ;;
        U-47)
            linux_config_lines /etc/postfix/main.cf mynetworks '^[[:space:]#]*mynetworks[[:space:]]*='
            for f in /etc/sendmail.cf /etc/mail/sendmail.cf; do linux_config_lines "$f" '릴레이 거부' 'relaying[[:space:]]+denied'; done ;;
        U-48)
            for f in /etc/sendmail.cf /etc/mail/sendmail.cf; do linux_config_lines "$f" PrivacyOptions 'privacyoptions|^[# ]*op'; done
            for f in /etc/exim.conf /etc/exim/exim.conf /etc/exim4/exim4.conf{,.template} /var/lib/exim4/config.autogenerated; do linux_config_lines "$f" 'EXPN·VRFY' 'expn|vrfy'; done ;;
        U-50|U-51)
            linux_details 'named 시작 링크' /etc/rc*.d/S*named* /etc/rc.d/rc*.d/S*named*
            if [[ "$code" == U-50 ]]; then
                for f in /etc/named.boot /etc/bind/named.boot; do linux_config_lines "$f" xfrnets 'xfrnets'; done
                expr=allow-transfer
            else
                expr=allow-update
                linux_config_lines /etc/bind/named.conf.options 'options 원문' '.'
            fi
            for f in /etc/named.conf /etc/bind/named.conf /etc/named.conf.options /etc/bind/named.conf.options; do
                linux_config_lines "$f" "$expr" "$expr"
            done ;;
        U-58) linux_sample 'snmpd 적재·활성 상태' systemctl list-units --all --plain --no-legend --type=service snmpd.service ;;
    esac
    case "$code" in
        U-35|U-53|U-54|U-55|U-56|U-57|U-62)
            for f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
                if [[ "$code" != U-62 ]]; then linux_config_lines "$f" listen_port '^[#[:space:]]*listen_port[[:space:]]*='; fi
                case "$code" in
                    U-35) linux_config_lines "$f" anonymous_enable 'anonymous_enable' ;;
                    U-53|U-62) linux_config_lines "$f" '배너와 다음 10행' 'ftpd_banner' 10 ;;
                    U-54) linux_config_lines "$f" 'TLS 버전' 'ssl_tlsv|ssl_sslv' ;;
                    U-56|U-57) linux_config_lines "$f" userlist 'userlist_(enable|deny|file)' ;;
                esac
            done
            for f in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
                if [[ "$code" != U-62 ]]; then linux_config_lines "$f" Port '^[#[:space:]]*port[[:space:]]'; fi
                case "$code" in
                    U-35) linux_config_lines "$f" Anonymous 'anonymous|useralias' ;;
                    U-53) linux_config_lines "$f" 'ServerIdent와 다음 10행' 'serverident' 10 ;;
                    U-56) linux_config_lines "$f" UseFtpUsers 'useftpusers' ;;
                    U-62) linux_config_lines "$f" 'DisplayLogin과 다음 10행' 'displaylogin' 10 ;;
                esac
            done ;;
    esac
    case "$code" in
        U-55)
            if linux_readable /etc/passwd 'FTP 계정'; then
                linux_sample 'FTP 계정' awk -F: '$1=="ftp"' /etc/passwd
            fi ;;
        U-56)
            local -a ftp_paths=(/etc/{ftpusers,ftpd/ftpusers,vsftpd.ftpusers,vsftpd/ftpusers,vsftpd.user_list,vsftpd/user_list})
            for f in ${lists[@]+"${lists[@]}"}; do
                for path in "${ftp_paths[@]}"; do
                    if [[ "$path" == "$f" ]]; then continue 2; fi
                done
                ftp_paths+=("$f")
            done
            linux_details 'FTP 접근 목록 속성' "${ftp_paths[@]}" ;;
        U-57)
            for f in /etc/{ftpusers,ftpd/ftpusers,vsftpd.ftpusers,vsftpd/ftpusers,vsftpd.user_list,vsftpd/user_list}; do
                linux_config_lines "$f" 'root 등록·주석' '(^|[[:space:]#])root([[:space:]#]|$)'
            done ;;
        U-62)
            linux_config_lines /etc/default/ftpd 'BANNER와 다음 10행' 'banner' 10
            for f in /etc/mail/sendmail.cf /etc/sendmail.cf; do linux_config_lines "$f" SmtpGreetingMessage 'smtpgreetingmessage|^[# ]*de'; done
            for f in /etc/named.conf /etc/bind/named.conf /etc/bind/named.conf.options; do
                linux_config_lines "$f" 'version과 다음 10행' 'version[[:space:]]' 10
            done ;;
    esac
}

linux_system_notes() {
    local f data row
    case "$1" in
        U-04|U-09)
            f=/etc/passwd
            [[ "$1" != U-09 ]] || f=/etc/group
            if linux_readable "$f" "$f 계정 목록"; then
                linux_sample "$f 계정 목록" cat "$f"
            fi
            if [[ "$1" == U-04 ]] && linux_readable /etc/shadow '/etc/shadow 전체'; then
                linux_sample '/etc/shadow 전체' cat /etc/shadow
            fi ;;
        U-28)
            if command -v ip >/dev/null; then
                linux_sample '인터페이스 IP·MAC' ip address show
                linux_sample '라우팅 테이블' ip route show
            else
                linux_sample '인터페이스 IP·MAC' ifconfig -a
                linux_sample '라우팅 테이블' netstat -rn
            fi
            if command -v ss >/dev/null; then linux_sample 'TCP·UDP 소켓' ss -H -antu
            else linux_sample 'TCP·UDP 소켓' netstat -antu; fi ;;
        U-58) linux_sample '프로세스 사용자 PID PPID 시작 시각 전체 인수' ps -ww -eo user=,pid=,ppid=,lstart=,args= ;;
        U-59|U-60|U-61)
            local seen_snmp=$'\n'
            for f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.local.conf /etc/snmpd.conf /etc/snmp/conf/snmpd.conf /SI/CM/config/snmp/snmpd.conf ${reference_snmpd_files[@]+"${reference_snmpd_files[@]}"}; do
                [[ "$seen_snmp" != *$'\n'"$f"$'\n'* ]] || continue
                seen_snmp+="$f"$'\n'
                if [[ ! -e "$f" && ! -L "$f" && -x "${f%/*}" ]]; then linux_note "$f SNMP 설정" '파일 없음'; continue; fi
                linux_readable "$f" "$f SNMP 설정" || continue
                linux_sample "$f SNMP 설정" awk '!/^[[:space:]]*(#|$)/ {print NR,$0}' "$f"
            done ;;
        U-53)
            for f in /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
                linux_config_lines "$f" 'FTP 설정·주석' '.'
            done ;;
        U-62)
            linux_config_lines /etc/ssh/sshd_config 'SSH 설정·주석' '.' ;;
        U-63) linux_details 'sudoers 소유자·그룹' /etc/sudoers ;;
        U-64)
            linux_sample '커널·호스트' uname -a
            linux_sample '배포판·코드명' lsb_release -a
            for f in /etc/*release*; do
                if [[ -f "$f" || -L "$f" ]]; then linux_config_lines "$f" '배포판 원문' '.'; fi
            done
            if [[ ! -e /etc/redhat-release ]]; then linux_readable /etc/redhat-release 'redhat-release' || :; fi
            linux_sample '호스트·하드웨어' hostnamectl status
            if command -v rpm >/dev/null; then linux_sample '설치 RPM' rpm -qa
            else linux_note '설치 RPM' 'rpm 명령 없음'; fi ;;
        U-65)
            for f in /etc/ntp.conf /etc/ntp/ntp.conf /etc/ntpsec/ntp.conf /etc/chrony/chrony.conf /etc/chrony.conf; do
                linux_config_lines "$f" '시간 서버·옵션·주석' '(^|[[:space:]#])(server|pool)[[:space:]]'
            done
            if command -v ss >/dev/null; then
                linux_subset 'UDP 123 사용 소켓' '$4~/:123$/ || $5~/:123$/' ss -H -aun
            else linux_subset 'UDP 123 사용 소켓' '$1~/^udp/ && ($4~/:123$/ || $5~/:123$/)' netstat -anu; fi
            data=$(command_exec systemctl is-active chronyd.service 2>/dev/null) || :
            case "$data" in active|inactive|failed|activating|deactivating|reloading) ;; *) data='확인 불가' ;; esac
            linux_note 'chronyd 활성 상태' "$data" ;;
        U-66)
            for f in /etc/syslog.conf /etc/rsyslog.conf /etc/rsyslog.d/{default,50-default}.conf; do
                linux_readable "$f" "$f 설정" || continue
                linux_sample "$f 설정" awk '!/^[[:space:]]*(#|$)/ {print NR,$0}' "$f"
            done ;;
        U-67)
            linux_details '로그 폴더 소유자·권한' /var/log
            if [[ -d /var/log && ! -L /var/log ]]; then
                linux_sample '로그 파일·폴더 속성' find /var/log -xdev \( -type d -o -type f \) -exec ls -ldb '{}' +
            fi ;;
    esac
}

# 이름 첫 글자가 알파벳이 아닌 로컬 계정은 소유자가 없는 UID와 구분한다.
linux_local_owners() {
    local owners uid f mounts row fs title='비영문자로 시작하는 계정의 파일'
    local -a match_uid=() local_dirs=()
    if [[ ! -f /etc/passwd || ! -r /etc/passwd ]] || ! owners=$(command_exec LC_ALL=C awk -F: 'NF==7 && $1~/^[^A-Za-z]/ && $3~/^[0-9]+$/ && !seen[$3]++ {print $3}' /etc/passwd 2>/dev/null); then
        linux_note "$title" '확인 불가'; return 0
    fi
    if [[ -z "$owners" ]]; then linux_note "$title" '대상 계정 없음'; return 0; fi
    while IFS= read -r uid; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        if (( ${#match_uid[@]} )); then match_uid+=(-o); fi
        match_uid+=(-uid "$uid")
    done <<< "$owners"
    if ! mounts=$(command_exec findmnt --kernel --raw --noheadings --output TARGET,FSTYPE 2>/dev/null); then
        linux_note "$title" '확인 불가 (마운트 목록)'; return 0
    fi
    for f in /etc /var /tmp /home /export; do
        fs=""
        while read -r row uid; do
            if [[ "$row" == / && -z "$fs" || "$row" == "$f" ]]; then fs="$uid"; fi
        done <<< "$mounts"
        case "$fs" in
            ext[234]|xfs|btrfs|zfs|f2fs|overlay|tmpfs)
                if [[ ! -L "$f" && -d "$f" ]]; then local_dirs+=("$f"); fi ;;
            *) linux_note "$f $title" '확인 불가 (로컬 여부 미확인)' ;;
        esac
    done
    if (( ${#match_uid[@]} && ${#local_dirs[@]} )); then
        linux_sample "$title" find "${local_dirs[@]}" -xdev -type f \( "${match_uid[@]}" \) -exec ls -ldb '{}' +
    fi
}

# 판정에서 선택한 검색 범위를 유지하고 하위 마운트는 같은 장치여도 따로 처리한다.
linux_mount_notes() {
    local code="$1" table="${mount_list:-}" remote="" target source fs point kind
    local root other pat eligible label='검색하지 않은 네트워크 마운트'
    local -a points=() blocked=() scan=() expr=() filters=()
    if [[ "$code" == U-33 ]]; then
        table=$(command_exec findmnt --kernel --uniq --raw --noheadings --output TARGET,SOURCE,FSTYPE 2>/dev/null) || table=""
    fi
    if [[ -z "$table" ]]; then
        linux_note "$label" '확인 불가 (마운트 목록)'
        if [[ "$code" != U-15 ]]; then linux_note '특수 파일' '확인 불가 (검색 범위 미확인)'; fi
        return 0
    fi
    while read -r target source fs; do
        [[ "$target" == /* && -n "$fs" ]] || { linux_note "$label" '확인 불가 (목록 형식)'; return 0; }
        printf -v point '%b' "$target"
        # 가상 파일시스템 자체가 이미 제외되므로 하위 가상 마운트를 반복하지 않는다.
        case "$point:$fs" in /proc/*:tmpfs|/sys/*:tmpfs|/sys/*:sysfs|/proc/*:proc) continue ;; esac
        points+=("$point")
        case "$fs" in
            nfs*|cifs|smb*|ncpfs|afs|glusterfs|ceph|sshfs|lustre|gpfs|9p|davfs|virtiofs|vboxsf|fuse.*)
                case "$fs" in fuse.lxcfs|fuse.gvfsd-fuse|fuse.portal) ;;
                    *) remote+="${remote:+$'\n'}$target ($fs) $source" ;;
                esac
                blocked+=("$point"); continue ;;
        esac
        if [[ "$code" == U-33 ]] && declare -F hidden_mount_class >/dev/null; then
            kind=$(hidden_mount_class "$fs")
            if [[ "$point" == /dev && "$fs" == tmpfs ]]; then kind=virtual; fi
        else
            case "$fs" in
                ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|bcachefs|nilfs2|overlay|tmpfs) kind=local ;;
                *) kind=unknown ;;
            esac
        fi
        if [[ "$kind" != local ]]; then blocked+=("$point")
        elif [[ "$code" == U-33 ]]; then scan+=("$point"); fi
    done <<< "$table"
    linux_preview "$label" "$remote"
    case "$code" in
        U-15) return 0 ;;
        U-25)
            scan=(${reference_scan_roots[@]+"${reference_scan_roots[@]}"})
            filters=(-perm -0002)
            label='전체 사용자 쓰기 가능 특수 파일' ;;
        U-33)
            filters=(-name '.*')
            label='숨김 특수 파일' ;;
    esac
    if [[ -z "${scan[0]:-}" ]]; then linux_note "$label" '확인 불가 (검색 경로 없음)'; fi
    for root in ${scan[@]+"${scan[@]}"}; do
        eligible=true
        for other in ${blocked[@]+"${blocked[@]}"}; do
            if [[ "$code" == U-33 && "$other" == /dev && "$root/" == /dev/shm/* ]]; then continue; fi
            if [[ "$root/" == "${other%/}/"* ]]; then eligible=false; break; fi
        done
        [[ "$eligible" == true && -d "$root" && ! -L "$root" ]] || continue
        expr=("$root" -xdev)
        for other in "${points[@]}" "${CIIP_TMP_ROOT:-}"; do
            [[ "$other" == "${root%/}/"* && "$other" != "$root" ]] || continue
            pat="${other//\\/\\\\}"; pat="${pat//\*/\\*}"; pat="${pat//\?/\\?}"; pat="${pat//\[/\\[}"
            expr+=(-path "$pat" -prune -o)
        done
        linux_sample "$label ($root)" find "${expr[@]}" "${filters[@]}" \
            \( -type s -o -type p -o -type c -o -type b \) -exec ls -ldbn '{}' +
    done
}
