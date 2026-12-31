#!/bin/bash

# Only the final filter output belongs in the command log. Never spool an
# unfiltered process list or configuration dump to the evidence file.
ciip_web_failure() {
    if declare -F command_log_failed >/dev/null; then command_log_failed; fi
    return 125
}

ciip_web_temp() {
    local reserved
    if [[ -n "${CIIP_COMMAND_DIR:-}" ]]; then
        reserved="$CIIP_COMMAND_DIR/web.${BASHPID:-$$}.$RANDOM$RANDOM"
        (umask 077; set -C; : > "$reserved") 2>/dev/null || { ciip_web_failure; return 125; }
    else
        reserved=$(umask 077; mktemp) && [[ -f "$reserved" && ! -L "$reserved" ]] || { ciip_web_failure; return 125; }
    fi
    if [[ -n "${1:-}" ]]; then printf -v "$1" '%s' "$reserved"
    else printf '%s\n' "$reserved"; fi
}

ciip_web_chdir() (
    if [[ "$2" == physical ]]; then cd -P -- "$1" && pwd
    else cd -- "$1" && pwd -P; fi
)

ciip_web_directory() {
    local path="$1" shown=""
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        path=$(command_quote "$1")
        if [[ "$2" == physical ]]; then shown="cd -P -- $path && pwd"
        else shown="cd -- $path && pwd -P"; fi
    fi
    ciip_web_output "$shown" ciip_web_chdir "$1" "$2"
}

ciip_web_output() (
    local shown="$1" tmp rc=0 read_rc=0
    shift
    set -o pipefail
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]]; then "$@"; return; fi
    tmp=$(ciip_web_temp) || return 125
    trap "$(printf 'command -p rm -f -- %q' "$tmp")" EXIT
    local -a codes
    "$@" | cat > "$tmp" && codes=("${PIPESTATUS[@]}") || codes=("${PIPESTATUS[@]}")
    (( codes[1] == 0 )) || { ciip_web_failure; return 125; }
    rc=${codes[0]}
    command_raw "$shown" "$tmp" "$rc"
    cat -- "$tmp" || read_rc=$?
    (( read_rc == 0 || read_rc == 141 )) || { ciip_web_failure; return 125; }
    return "$rc"
)

# web_source is the caller's argv array. The filter receives the original
# stdout and pipefail keeps a failed producer distinct from zero matches.
ciip_web_run_filter() {
    LC_ALL=C "${web_source[@]}" | LC_ALL=C "$@"
}

ciip_web_filter() {
    local arg shown=""
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        shown=LC_ALL=C
        for arg in "${web_source[@]}"; do shown+=" $(command_quote "$arg")"; done
        shown+="${web_redirect_in:-} | LC_ALL=C"
        for arg in "$@"; do shown+=" $(command_quote "$arg")"; done
    fi
    ciip_web_output "$shown" ciip_web_run_filter "$@"
}

# Service state only needs a matching token. Keep the executable and the
# instance options for the two readers which compare configuration paths.
ciip_web_process_filter() {
    local product="$1" mode="$2" pattern="$3"
    if [[ "$mode" != instance || "$product" == Tomcat ]]; then
        ciip_web_filter awk 'length($0) {seen=1} match($0,pattern) {print substr($0,RSTART,RLENGTH)} END {if (mode=="state" && !seen) exit 1}' "mode=$mode" "pattern=$pattern" -
        return
    fi
    ciip_web_filter awk '
        product=="Apache" {
            if ($1 !~ /(^|\/)(httpd|apache2)([.](prefork|worker|event))?:?$/) {
                if (match($0,pattern)) print substr($0,RSTART,RLENGTH)
                next
            }
            printf "%s",$1
            for(i=2;i<=NF;i++) if ($i ~ /^-[df]/ || $(i-1)=="-f") printf " %s",$i
            print ""
        }
        product=="Nginx" {
            if ($1!="nginx:" || $2!="master" || $3!="process") {
                if (match($0,pattern)) print substr($0,RSTART,RLENGTH)
                next
            }
            printf "%s %s %s",$1,$2,$3
            if (NF>=4) printf " %s",$4
            for(i=5;i<=NF;i++) if ($i ~ /^-[pc]/ || $(i-1)=="-c" || $(i-1)=="-p") printf " %s",$i
            print ""
        }
    ' "product=$product" "pattern=$pattern" -
}

ciip_web_ps() {
    local -a web_source=(ps -e -ww -o args=)
    ciip_web_process_filter "$@"
}

# "PID PPID UID arguments" for each process, for systems without a usable ps.
# Only processes whose status and arguments are both readable are printed.
ciip_web_proc_list() {
    local entry key value rest parent owner line
    for entry in /proc/[0-9]*; do
        parent="" owner=""
        while read -r key value rest; do
            case "$key" in PPid:) parent=$value ;; Uid:) owner=${rest%%[[:blank:]]*} ;; esac
        done 2>/dev/null < "$entry/status" || continue
        line="$(LC_ALL=C tr '\0\n' '  ' 2>/dev/null < "$entry/cmdline")" || continue
        [[ -z "$line" ]] || printf '%s %s %s %s\n' "${entry##*/}" "$parent" "$owner" "$line"
    done
}

ciip_web_proc_list_filter() { ciip_web_proc_list 2>/dev/null | LC_ALL=C "$@"; }

# Run an awk program over "PID PPID UID arguments" from ps, or from /proc.
ciip_web_process_owners() {
    local program="$1" arg shown=""
    local -a web_source=(ps -e -ww -o pid= -o ppid= -o uid= -o args=)
    if type -P ps >/dev/null && ciip_web_filter awk "$program" "product=$2" - 2>/dev/null; then return 0; fi
    [[ -r /proc/self/status ]] || return 1
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        shown="$(declare -f ciip_web_proc_list); ciip_web_proc_list 2>/dev/null | LC_ALL=C"
        for arg in awk "$program" "product=$2" -; do shown+=" $(command_quote "$arg")"; done
    fi
    ciip_web_output "$shown" ciip_web_proc_list_filter awk "$program" "product=$2" -
}

# Print "UID executable options" for each Apache or Nginx master, leaving out
# queries such as "httpd -t" or "httpd -M". Any user can
# choose the arguments of a process, so callers must check the UID before they
# pass a configuration path to the server binary, and must never execute the
# reported executable. Returns non-zero when the process list cannot be read.
ciip_web_owned_masters() {
    ciip_web_process_owners '
        NF >= 4 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
            seen=1
            if (product=="Apache") {
                if ($4 !~ /(^|\/)(httpd|apache2)([.](prefork|worker|event))?:?$/) next
                for (i=5;i<=NF;i++) if ($i ~ /^-[tMVvSlLhT]$/) next
                text=$3 " " $4; first=5
            } else if (product=="Nginx") {
                if ($4!="nginx:" || $5!="master" || $6!="process") next
                text=$3 " " $7; first=8
            } else next
            for (i=first;i<=NF;i++)
                if ($i ~ /^-[dfpc]/ || $(i-1) ~ /^-[dfpc]$/ ||
                    (product=="Apache" && ($i ~ /^-[CD]/ || $(i-1)=="-D"))) text=text " " $i
            own[$1]=text; parent[$1]=$2; order[++n]=$1
        }
        END {
            for (i=1;i<=n;i++) if (!(parent[order[i]] in own)) print own[order[i]]
            if (!seen) exit 1
        }
    ' "$1"
}

# Print the UIDs of the workers started by a master that runs as root. Only
# root can create such a child, so the UID is the real service account.
ciip_web_worker_uids() {
    ciip_web_process_owners '
        NF >= 4 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
            seen=1
            if (product=="Apache" ? $4 !~ /(^|\/)(httpd|apache2)([.](prefork|worker|event))?:?$/ : $4!="nginx:") next
            uid[$1]=$3; parent[$1]=$2
        }
        END {
            for (pid in uid) {
                up=parent[pid]
                if ((up in uid) && uid[up]==0 && uid[pid]!=0 && !(uid[pid] in shown)) { shown[uid[pid]]=1; print uid[pid] }
            }
            if (!seen) exit 1
        }
    ' "$1"
}

ciip_web_cmdline() {
    local -a web_source=(tr '\0' ' ')
    local web_redirect_in=""
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then web_redirect_in=" < $(command_quote "$1")"; fi
    ciip_web_process_filter "$2" "$3" "$4" < "$1" 2>/dev/null
}

ciip_web_proc_scan() {
    local entry line
    for entry in /proc/[0-9]*/cmdline; do
        [[ -r "$entry" ]] || continue
        line="$(LC_ALL=C tr '\0' ' ' < "$entry" 2>/dev/null)" || continue
        printf '%s\n' "$line"
    done | LC_ALL=C awk "$2" "pattern=$1" -
}

ciip_web_proc_state() {
    # Even a successfully read empty cmdline produces one line. Failed reads
    # produce none, including when a process disappears during collection.
    local filter='match($0,pattern) {print substr($0,RSTART,RLENGTH)} END {if (!NR) exit 3}'
    local shown="" pattern_arg filter_arg
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        command_quote "$1" pattern_arg
        command_quote "$filter" filter_arg
        shown="for entry in /proc/[0-9]*/cmdline; do [[ -r \"\$entry\" ]] || continue; line=\"\$(LC_ALL=C tr '\0' ' ' < \"\$entry\" 2>/dev/null)\" || continue; printf '%s\n' \"\$line\"; done | LC_ALL=C awk $filter_arg pattern=$pattern_arg -"
    fi
    ciip_web_output "$shown" ciip_web_proc_scan "$1" "$filter"
}

# Report-only note when the inspected web server or WAS has no running process.
# Reads the process list; it never changes a verdict.
ciip_web_state() {
    local name pattern processes="" found=0
    local webtob='^(([^[:blank:]]*/)?(wsm|htl|hth[0-9]*|webtob)([[:blank:]]|$)|WebtoB[[:blank:]]+Engine-[0-9]+)'
    local lib="${SCRIPT_DIR:-.}/lib"
    if [[ -f "$lib/jeus.sh" ]]; then
        # The WAS alone decides: a running WebtoB must not hide a stopped JEUS.
        name="JEUS" pattern='jeus[.][A-Za-z0-9_.]*Bootstrapper|DomainAdminServerBootstrappe[r]'
    elif [[ -f "$lib/webtob.sh" ]]; then name="WebtoB" pattern="$webtob"
    elif [[ -f "$lib/apache.sh" ]]; then
        name="Apache" pattern='^([^[:blank:]]*/)?(httpd|apache2)([.](prefork|worker|event))?([[:blank:]:]|$)'
    elif [[ -f "$lib/nginx.sh" ]]; then name="Nginx" pattern='^(nginx:|([^[:blank:]]*/)?nginx([[:blank:]]|$))'
    elif [[ -f "$lib/tomcat.sh" ]]; then name="Tomcat" pattern='org[.]apache[.]catalina[.]startup[.]Bootstrap'
    else return 0; fi
    if processes="$(ciip_web_ps "$name" state "$pattern" 2>/dev/null)"; then
        found=1
    elif processes="$(ciip_web_proc_state "$pattern" 2>/dev/null)"; then
        found=1
    fi
    if (( ! found )); then
        printf '%s' "프로세스 조회에 실패해 ${name} 실행 여부를 확인하지 못했습니다."
    elif ! (command -p grep -Eq "$pattern") <<< "$processes"; then
        printf '%s' "점검을 실행한 서버에서 ${name} 프로세스가 확인되지 않았습니다(중지 상태로 보임). 판정은 설정·증적 기준입니다."
    fi
    return 0
}

# Read a link and record the command.
ciip_web_read_link() {
    if command -v readlink >/dev/null 2>&1; then command_value readlink "$1" 2>/dev/null; return; fi
    command_value LC_ALL=C ls -ld "$1" >/dev/null 2>&1 || return 1
    ciip_read_link "$1"
}

# Follow a link. web_link_original is the file or directory it leads to.
# web_link_unsafe is the first path on the way (directory, link or original) that
# an account other than root or $2 owns or can change. The command $3 can accept a
# directory that only its group can change. Fails when the link cannot be followed.
# Callers load account_sources.sh.
ciip_web_link_origin() {
    local rest="${1#/}" current="" part next state hops=0
    web_link_original="" web_link_unsafe=""
    [[ "$1" == /* && ! "$1" =~ [[:cntrl:]] ]] || return 1
    while :; do
        state="$(command_value stat -c '%u %a' "${current:-/}" 2>/dev/null ||
            command_value stat -f '%u %Op' "${current:-/}" 2>/dev/null)" || return 1
        [[ "$state" =~ ^[0-9]+\ [0-7]+$ ]] || return 1
        [[ -n "$web_link_unsafe" ]] || { [[ "${state% *}" == 0 || "${state% *}" == "${2:-0}" ]] &&
            { (( !(8#${state#* } & 0022) )) ||
              { [[ -n "${3:-}" ]] && (( (8#${state#* } & 01022) == 0020 )) && "$3" "${current:-/}"; }; }; } ||
            web_link_unsafe="${current:-/}"
        while :; do
            [[ -n "$rest" ]] || break 2
            part="${rest%%/*}"
            if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
            case "$part" in ''|.) continue ;; ..) current="${current%/*}"; continue ;; esac
            next="$current/$part"
            [[ -L "$next" ]] || break
            hops=$((hops+1))
            (( hops <= 40 )) || return 1
            state="$(command_value stat -c '%u' "$next" 2>/dev/null || command_value stat -f '%u' "$next" 2>/dev/null)" || return 1
            [[ -n "$web_link_unsafe" || "$state" == 0 || "$state" == "${2:-0}" ]] || web_link_unsafe="$next"
            part="$(ciip_web_read_link "$next")" && [[ -n "$part" && ! "$part" =~ [[:cntrl:]] ]] || return 1
            [[ "$part" != /* ]] || current=""
            rest="${part#/}${rest:+/$rest}"
        done
        current="$next"
    done
    [[ "${current:-/}" -ef "$1" ]] || return 1
    web_link_original="${current:-/}"
}

# Others who can write to the folder of a file argument can replace the file. Prints each
# such folder that the checked paths leave out. $1 is the number of leading arguments.
ciip_web_open_folders() {
    local count="$1" path folder other mode owner shown seen=$'\n'
    shift
    for path in "$@"; do
        (( count-- > 0 )) || break
        [[ "$path" == /* && -f "$path" ]] || continue
        folder="${path%/*}"; folder="${folder:-/}"
        [[ "$seen" != *$'\n'"$folder"$'\n'* ]] || continue
        seen+="$folder"$'\n'
        for other in "$@"; do [[ ! "$other" -ef "$folder" ]] || continue 2; done
        mode="$(command_value stat -Lc '%a %u' "$folder" 2>/dev/null ||
                command_value stat -Lf '%Mp%Lp %u' "$folder" 2>/dev/null)" || mode=""
        ciip_display_name shown "$folder"
        if [[ ! "$mode" =~ ^[0-7]{1,4}\ [0-9]+$ ]]; then
            printf -- '- 설정 파일이 있는 폴더의 권한 확인 불가: %s\n' "$shown"
            continue
        fi
        owner="${mode#* }" mode="${mode% *}"
        if (( (8#$mode & 0022) != 0 )); then
            printf -- '- 설정 파일이 있는 폴더에 그룹 또는 기타 사용자 쓰기 권한 있음: %s (권한 %s)\n' "$shown" "$mode"
        fi
        # The folder owner can replace the file even when the file itself is protected.
        if [[ "${approved_uid:-}" =~ ^[0-9]+$ && "$owner" != 0 && "$owner" != "$approved_uid" ]]; then
            printf -- '- 설정 파일이 있는 폴더의 소유자가 승인된 계정이 아님: %s (소유자 UID %s)\n' "$shown" "$owner"
        fi
    done
}

# Others who can write to a directory above the configuration can replace the folders below
# it. A sticky bit keeps entries of other accounts in place. $1 is the number of leading
# arguments: a copy may sit in a shared folder, so directories above those only ask for a
# review. The owner of a directory can always replace what is inside, so an owner other than
# root and approved_uid asks for a review too, as does the owner of a link in a sticky folder.
# Directories among the checked paths are judged by the caller. Sets web_above_open,
# web_above_count (the same number as text), web_above_review and web_above_notes, whose lines
# each start with a newline.
ciip_web_above() {
    local supplied="$1" phase index path rest part current target hops mode seen=$'\n'
    web_above_open=0 web_above_count="" web_above_review=0 web_above_notes=""
    shift
    declare -F ciip_read_link >/dev/null || source "$SCRIPT_DIR/lib/account_sources.sh" || return 1
    for phase in found supplied; do
        index=0
        for path in "$@"; do
            index=$((index+1))
            if [[ "$phase" == found ]]; then (( index > supplied )) || continue
            else (( index <= supplied )) || break; fi
            [[ "$path" == /* && -e "$path" ]] || continue
            # Look up one name at a time as the system does. Every directory that is searched
            # counts, including those on the way through a link. current holds no links.
            rest="${path#/}" current="" hops=0
            while [[ -n "$rest" ]]; do
                part="${rest%%/*}"
                if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
                case "$part" in ''|.) continue ;; ..) current="${current%/*}"; continue ;; esac
                if [[ "$seen" != *$'\n'"${current:-/}"$'\n'* ]]; then ciip_web_above_check "$@"; fi
                if [[ ! -L "$current/$part" ]]; then current+="/$part"; continue; fi
                hops=$((hops+1))
                if (( hops > 40 )) || ! target="$(ciip_web_read_link "$current/$part")" || [[ -z "$target" ]]; then
                    web_above_review=$((web_above_review+1))
                    ciip_display_name part "$current/$part"
                    web_above_notes+=$'\n'"- 링크 원본 확인 불가: $part"
                    break
                fi
                if [[ "$seen" != *$'\n'"$current/$part"$'\n'* ]]; then
                    seen+="$current/$part"$'\n'
                    # Only a shared folder with the sticky bit lets the owner of a link replace
                    # it while other accounts cannot. The other folders are judged themselves.
                    mode="$(command_value stat -Lc '%a' "${current:-/}" 2>/dev/null ||
                            command_value stat -Lf '%Mp%Lp' "${current:-/}" 2>/dev/null)" || mode=""
                    if [[ "$mode" =~ ^[0-7]{1,4}$ ]] && (( (8#$mode & 01000) && (8#$mode & 0022) )); then
                        mode="$(command_value stat -c '%u' "$current/$part" 2>/dev/null ||
                                command_value stat -f '%u' "$current/$part" 2>/dev/null)" || mode=""
                        ciip_web_above_owner "$mode" "$current/$part" "링크"
                    fi
                fi
                [[ "$target" != /* ]] || current=""
                rest="$target${rest:+/$rest}"
            done
        done
    done
    if (( web_above_open )); then web_above_count=", 상위 폴더 ${web_above_open}개"; fi
}

# 0 when an ACL may let another account write to the directory $1 with the mode $2.
ciip_web_acl_write() {
    local listing permissions
    # The sticky bit keeps the entries of other accounts in place.
    (( (8#$2 & 01000) == 0 )) || return 1
    listing="$(command_value LC_ALL=C ls "${ls_flags:--ld}" "$1" 2>/dev/null)" || return 0
    if [[ "${ls_flags:-}" == -lde ]]; then [[ "$listing" == *$'\n'*" allow "* ]]; return; fi
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ ]] || return 1
    [[ "$OSTYPE" == linux* ]] || return 0
    # With an ACL on Linux, the group bits are the most that any entry can give.
    (( (8#$2 & 0020) != 0 )) || return 1
    listing="$(command_value LC_ALL=C getfacl -cnp "$1" 2>/dev/null)" && [[ "$listing" == *user::* ]] || return 0
    [[ $'\n'"$listing" =~ $'\n'(user|group):[1-9][0-9]*:.w ]]
}

# Uses approved_uid of the caller. Without it the check never passes, so nothing is added.
ciip_web_above_owner() {
    local shown label="$3의 소유자가 root나 승인된 계정이 아님"
    [[ "${approved_uid:-}" =~ ^[0-9]+$ && "$1" != 0 && "$1" != "$approved_uid" ]] || return 0
    ciip_display_name shown "$2"
    web_above_review=$((web_above_review+1))
    [[ -n "$1" ]] || label="$3의 소유자 확인 불가"
    web_above_notes+=$'\n'"- $label: $shown${1:+ (소유자 UID $1)}"
}

# Uses phase, path, current and seen of ciip_web_above.
ciip_web_above_check() {
    local other mode shown folder="${current:-/}" label="" uid=""
    # The folder of a file argument is handled by ciip_web_open_folders.
    if [[ "$phase" == supplied && ! -d "$path" && "${path%/*}/" -ef "$folder" ]]; then return 0; fi
    seen+="$folder"$'\n'
    for other in "$@"; do
        if [[ "$other" == /* && -d "$other" && ! -L "${other%/}" && "$other" -ef "$folder" ]]; then return 0; fi
    done
    mode="$(command_value stat -Lc '%a %u' "$folder" 2>/dev/null ||
            command_value stat -Lf '%Mp%Lp %u' "$folder" 2>/dev/null)" || mode=""
    if [[ "$mode" =~ ^[0-7]{1,4}\ [0-9]+$ ]]; then uid="${mode#* }" mode="${mode% *}"; else mode=""; fi
    if [[ -z "$mode" ]]; then
        label="상위 폴더의 권한 확인 불가"
        web_above_review=$((web_above_review+1))
    elif (( (8#$mode & 01002) == 0002 )); then
        label="상위 폴더에 기타 사용자 쓰기 권한 있음"
        if [[ "$phase" == found ]]; then web_above_open=$((web_above_open+1))
        else web_above_review=$((web_above_review+1)); fi
    elif ciip_web_acl_write "$folder" "$mode"; then
        label="상위 폴더의 ACL 쓰기 권한 확인 필요"
        web_above_review=$((web_above_review+1))
    fi
    if [[ -n "$label" ]]; then
        ciip_display_name shown "$folder"
        web_above_notes+=$'\n'"- $label: $shown (권한 ${mode:-알 수 없음})"
    fi
    if [[ -n "$uid" ]]; then ciip_web_above_owner "$uid" "$folder" "상위 폴더"; fi
}

# 누락과 링크 순환·상위 폴더 접근 실패를 구분한다.
ciip_web_absent() {
    local path="$1" target hops=0
    [[ "$path" == /* && ! -e "$path" ]] || return 1
    while [[ "$path" != / ]]; do
        if [[ -e "$path" ]]; then
            [[ -d "$path" && -x "$path" ]]
            return
        elif [[ -L "$path" ]]; then
            (( hops < 40 )) || return 1
            hops=$((hops+1))
            target="$(ciip_web_read_link "$path")" && [[ -n "$target" && ! "$target" =~ [[:cntrl:]] ]] || return 1
            [[ "$target" == /* ]] || target="${path%/*}/$target"
            [[ "$target" != "$path" && ! -e "$target" ]] || return 1
            path="$target"
        else
            path="${path%/*}"
            path="${path:-/}"
        fi
    done
    [[ -x / ]]
}
