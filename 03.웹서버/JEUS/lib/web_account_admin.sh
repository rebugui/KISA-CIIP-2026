#!/bin/bash
source "$SCRIPT_DIR/lib/account_sources.sh" || return 1

# sudoers를 읽기만 한다(sudo 실행 없음). 0: 해당 계정 규칙 없음, 1: 전체 명령 허용, 2: 읽기 불가·복잡한 규칙.
scan_sudoers() {
    local file="$1" depth="$2" user="$3" uid="$4" groups="$5" gids="$6"
    local line logical="" who rest path entry found=0 rc matched
    local include='^[[:space:]]*[#@]include(dir)?[[:space:]]+([^[:space:]]+)[[:space:]]*$'
    local full='^ALL[[:space:]]*=[[:space:]]*(\([[:space:]]*(ALL|root)([[:space:]]*:[[:space:]]*ALL)?[[:space:]]*\))?[[:space:]]*((NOPASSWD|PASSWD|SETENV):[[:space:]]*)*ALL[[:space:]]*$'
    (( depth < 10 )) && [[ -f "$file" && -r "$file" ]] || return 2
    command_read "$file"
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ "$line" == *\\ ]]; then logical+="${line%\\} "; continue; fi
        line="$logical$line"; logical=""
        if [[ "$line" =~ $include ]]; then
            path="${BASH_REMATCH[2]}"
            [[ "$path" != *[%\\\"]* ]] || return 2
            [[ "$path" == /* ]] || path="${file%/*}/$path"
            if [[ "$line" == *includedir* ]]; then
                [[ -d "$path" && -r "$path" && -x "$path" ]] || return 2
                for entry in "$path"/*; do
                    [[ -e "$entry" ]] || continue
                    [[ "${entry##*/}" != *.* && "$entry" != *~ ]] || continue
                    rc=0; scan_sudoers "$entry" $((depth + 1)) "$user" "$uid" "$groups" "$gids" || rc=$?
                    (( rc != 2 )) || return 2
                    (( rc != 1 )) || found=1
                done
            else
                rc=0; scan_sudoers "$path" $((depth + 1)) "$user" "$uid" "$groups" "$gids" || rc=$?
                (( rc != 2 )) || return 2
                (( rc != 1 )) || found=1
            fi
            continue
        fi
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -n "$line" ]] || continue
        [[ "$line" != \#* || "$line" =~ ^#[0-9] ]] || continue
        line="${line%%[[:space:]]\#[!0-9]*}"
        case "$line" in
            # 다른 계정의 암호를 요구하는 설정이면 ALL 규칙만으로 권한을 판단할 수 없다.
            Defaults*[[:space:],:]targetpw*|Defaults*[[:space:],:]rootpw*|Defaults*[[:space:],:]runaspw*) return 2 ;;
            Defaults*|Runas_Alias[[:space:]]*|Host_Alias[[:space:]]*|Cmnd_Alias[[:space:]]*|Cmd_Alias[[:space:]]*) continue ;;
            User_Alias[[:space:]]*) return 2 ;;
        esac
        who="${line%%[[:space:]]*}"
        rest="${line#"$who"}"; rest="${rest#"${rest%%[![:space:]]*}"}"
        # 목록·부정·넷그룹·따옴표 표기는 해석하지 않는다.
        case "$who$rest" in *,*=*) [[ "${line%%=*}" != *,* ]] || return 2 ;; esac
        case "$who" in '!'*|+*|%:*|*\"*|*\\*|*=*) return 2 ;; esac
        matched=0
        case "$who" in
            ALL|"$user"|"#$uid") matched=1 ;;
            "%#"*) [[ " $gids " != *" ${who#%#} "* ]] || matched=1 ;;
            %*) [[ " $groups " != *" ${who#%} "* ]] || matched=1 ;;
        esac
        (( matched )) || continue
        [[ "$rest" =~ $full ]] || return 2
        found=1
    done < "$file"
    [[ -z "$logical" ]] || return 2
    return "$found"
}

# 0: 관리자 권한 없음, 1: sudo 전체 명령 허용, 2: 확인 불완전.
web_account_admin_state() {
    local uid="$1" passwd=/etc/passwd group=/etc/group nss=/etc/nsswitch.conf conf=/etc/sudo.conf
    local names name pairs groups gids file="" candidate found=0 rc
    [[ -f "$passwd" && -r "$passwd" && -f "$group" && -r "$group" ]] || return 2
    ! ciip_external_account_source passwd || return 2
    ! ciip_external_account_source group || return 2
    for candidate in /etc/sudoers /usr/local/etc/sudoers; do
        [[ ! -e "$candidate" ]] || { file="$candidate"; break; }
    done
    names="$(command_exec awk -F: '$3 == uid { print $1 }' "uid=$uid" "$passwd")" && [[ -n "$names" ]] || return 2
    if [[ -e "$nss" ]]; then
        [[ -r "$nss" ]] || return 2
        command_exec awk '{ sub(/#.*/, "") } /^[ \t]*sudoers[ \t]*:/ { sub(/^[^:]*:/, ""); for (i=1; i<=NF; i++) if ($i != "files") exit 1 }' "$nss" || return 2
    fi
    if [[ -e "$conf" ]]; then
        [[ -r "$conf" ]] || return 2
        # 기본 sudoers 플러그인 외의 플러그인은 해석하지 않는다.
        command_exec awk '$1 == "Plugin" && !(NF == 3 && $2 ~ /^sudoers_(policy|io|audit)$/ && $3 ~ /(^|\/)sudoers\.so$/) { exit 1 }' "$conf" || return 2
    fi
    for name in $names; do
        pairs="$(command_exec CIIP_WEB_NAME="$name" awk -F: '
            BEGIN { name=ENVIRON["CIIP_WEB_NAME"] }
            FILENAME == ARGV[1] { if ($1 == name) primary[$4]=1; next }
            {
                member = ($3 in primary); n = split($4, list, ",")
                for (i=1; i<=n; i++) if (list[i] == name) member=1
                if (member) print $1, $3
            }
            END { for (g in primary) print "-", g }
        ' "$passwd" "$group")" || return 2
        groups="$(awk '$1 != "-" { printf "%s ", $1 }' <<< "$pairs")"
        gids="$(awk '{ printf "%s ", $2 }' <<< "$pairs")"
        [[ " $gids " != *" 0 "* ]] || return 2
        if [[ -z "$file" ]]; then
            ! command -v sudo >/dev/null 2>&1 && [[ ! -e /usr/bin/sudo && ! -e /usr/local/bin/sudo ]] || return 2
            continue
        fi
        rc=0; scan_sudoers "$file" 0 "$name" "$uid" "$groups" "$gids" || rc=$?
        (( rc != 2 )) || return 2
        (( rc != 1 )) || found=1
    done
    return "$found"
}

# 설정을 실행하지 않고 지정한 주 파일의 실행 계정 지시자만 읽는다.
web_worker_config_note() {
    local product="$1" file="$2" rows defaults
    if [[ "$file" != /* || ! -f "$file" || ! -r "$file" ]] ||
       ! rows=$(command_exec LC_ALL=C awk -v product="$product" '
          product=="Apache" && tolower($1)~/^(user|group)$/ {
              v=$2; q=substr(v,1,1)
              if ((q=="\"" || q==sprintf("%c",39)) && length(v)>1 && substr(v,length(v))==q)
                  v=substr(v,2,length(v)-2)
              if (v !~ /^[a-zA-Z0-9_.$#{}-]+$/ || (NF>2 && $3 !~ /^#/)) v="확인 불가"
              print NR "행 " $1 " " v
          }
          product=="Nginx" && $1=="user" {
              ok=($0 ~ /^[[:space:]]*user[[:space:]]+[a-zA-Z0-9_.-]+([[:space:]]+[a-zA-Z0-9_.-]+)?[[:space:]]*;/)
              sub(/;.*/, ""); $1=$1
              print NR "행 " (ok ? $0 : "user 확인 불가")
          }' "$file" 2>/dev/null); then
        printf '확인 불가'
    else
        rows=${rows//$'\n'/, }
        printf '%s (%s)' "${rows:-없음}" "$file"
        if [[ "$product" == Apache && "$rows" == *'APACHE_RUN_'* ]]; then
            if defaults=$(command_exec LC_ALL=C awk '
                { sub(/^[[:space:]]*(export[[:space:]]+)?/, "") }
                /^APACHE_RUN_(USER|GROUP)=/ {
                    key=substr($0,1,index($0,"=")); v=substr($1,length(key)+1); q=substr(v,1,1)
                    if ((q=="\"" || q==sprintf("%c",39)) && length(v)>1 && substr(v,length(v))==q)
                        v=substr(v,2,length(v)-2)
                    if (v !~ /^[a-zA-Z0-9_.-]+$/ || (NF>1 && $2 !~ /^#/)) v="확인 불가"
                    print key v
                }
            ' /etc/apache2/envvars 2>/dev/null); then
                defaults=${defaults//$'\n'/, }
                printf '\n- 참고 envvars: %s' "${defaults:-없음}"
            else
                printf '\n- 참고 envvars: 확인 불가'
            fi
        fi
    fi
}
