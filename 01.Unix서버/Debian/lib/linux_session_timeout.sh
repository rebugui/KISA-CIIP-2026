#!/bin/bash
# 두 배포판의 U-12와 U-30에서 쓰는 함수. 경로는 줄 단위 결과에 섞지 않고 인자 번호로 돌려준다.
# 한 줄에서 읽어 들이는 파일 이름을 구한다. 없으면 빈 값, 둘 이상이면 "?"이다.
linux_source_name_awk='
    function source_name(text,    n) {
        n = gsub(/(^|[;&|()[:space:]])\\?([.]|source)[[:space:]]/, "&", text)
        if (n != 1) return n ? "?" : ""
        sub(/.*(^|[;&|()[:space:]])\\?([.]|source)[[:space:]]+/, "", text)
        sub(/[[:space:];].*/, "", text); gsub(/["\047]/, "", text)
        sub(/^([$]HOME|[$][{]HOME[}])\//, "~/", text)
        return text
    }'

# 링크를 한 단계씩 따라가며 일반 사용자가 지나갈 수 없는 폴더를 찾으면 startup_mode에 적고 0을 돌려준다.
linux_path_closed() {
    local rest="${1#/}" current="" part target mode count=0
    while [[ -n "$rest" ]]; do
        part=${rest%%/*}
        [[ "$rest" == */* ]] && rest=${rest#*/} || rest=""
        case "$part" in
            ""|.) continue ;;
            ..) current=${current%/*}; continue ;;
        esac
        if [[ -L "$current/$part" ]]; then
            count=$((count + 1))
            target=$(command_exec readlink -- "$current/$part" 2>/dev/null) && (( count <= 40 )) ||
                { startup_mode="$current/$part 확인 불가"; return 0; }
            [[ "$target" != /* ]] || current=""
            rest="$target${rest:+/$rest}"
            continue
        fi
        current+="/$part"
        [[ -n "$rest" ]] || return 1
        mode=$(command_exec stat -c '0%a' -- "$current" 2>/dev/null) || mode="확인 불가"
        [[ "$mode" =~ ^[0-7]+$ ]] && (( 8#$mode & 1 )) && continue
        startup_mode="$current $mode"
        return 0
    done
    return 1
}

# 일반 사용자의 로그인 셸이 읽을 수 없으면 0을 돌려주고 권한을 startup_mode에 둔다.
linux_startup_hidden() {
    local directory="${1%/*}"
    startup_mode=$(command_exec stat -Lc '0%a' -- "$1" 2>/dev/null) || startup_mode="확인 불가"
    [[ "$startup_mode" =~ ^[0-7]+$ ]] && (( 8#$startup_mode & 4 )) || return 0
    # 링크이면 대상이 있는 폴더도 모두 지나갈 수 있어야 한다.
    if [[ -L "$1" || -L "$directory" ]] && linux_path_closed "$1"; then return 0; fi
    [[ "$directory" == */profile.d ]] || return 1
    startup_mode=$(command_exec stat -Lc '0%a' -- "$directory" 2>/dev/null) || startup_mode="확인 불가"
    [[ "$startup_mode" =~ ^[0-7]+$ ]] && (( (8#$startup_mode & 5) == 5 )) && return 1
    startup_mode="$directory $startup_mode"
}

# 전역 파일이 읽어 들이는 목록 밖의 파일에서 $1(TMOUT 또는 umask)을 찾아 "인자 번호 행 번호 종류 파일"을 출력한다.
# 종류는 found, fixed(읽기 전용 TMOUT), unread(조회 실패)다. 읽어 들인 파일이 다시 읽는 파일도 다섯 단계까지 본다.
# 변수나 상대 경로로 적은 이름과 eval로 만든 명령은 따라가지 않는다. 그룹·기타 쓰기를 막는 umask는 출력하지 않는다.
linux_sourced_files() {
    local word="$1" rows index line name where kind round known=$'\n' other
    shift
    local -a scan=("$@") origins=() next next_origins
    for name in "$@"; do known+="$name"$'\n'; done
    for round in 1 2 3 4 5; do
        rows=$(command_exec awk '
            BEGIN { for (i=1; i<ARGC; i++) file[ARGV[i]]=i }
            FNR == 1 { held="" }
            {
                if (held == "") start=FNR
                line=held $0; held=""
                if (line ~ /^[[:space:]]*#/) next
                # 주석은 다음 줄로 이어지지 않는다.
                if (!sub(/[[:space:]]#.*/, "", line) && sub(/\\$/, "", line)) { held=line; next }
                n=split(line, part, /[;&|()]+/)
                for (i=1; i<=n; i++) {
                    text=part[i]
                    while (sub(/^[[:space:]]*(then|do|else|elif|if|while|until|builtin|command|[!{]|function[[:space:]]+[^[:space:]]+|[A-Za-z_][A-Za-z0-9_]*=[^[:space:]"\047]*)[[:space:]]+/, "", text)) ;
                    if (!sub(/^[[:space:]]*\\?([.]|source)[[:space:]]+/, "", text)) continue
                    if (text ~ /^"[^"]*"/) { sub(/^"/, "", text); sub(/".*/, "", text) }
                    else if (text ~ /^\047[^\047]*\047/) { sub(/^\047/, "", text); sub(/\047.*/, "", text) }
                    else sub(/[[:space:]<>].*/, "", text)
                    if (text ~ /^\// && text !~ /[$`]/) print file[FILENAME], start, text
                }
            }
        ' "${scan[@]}" 2>/dev/null) || return 0
        next=() next_origins=()
        while IFS=' ' read -r index line name; do
            [[ -n "$name" && -f "$name" && "$known" != *$'\n'"$name"$'\n'* ]] || continue
            where="$index $line"
            (( round == 1 )) || where="${origins[index-1]}"
            kind=""
            if [[ ! -r "$name" ]]; then
                kind=unread
            elif other=$(command_exec awk -v word="$word" '
                { sub(/^[[:space:]]*#.*/, ""); sub(/[[:space:]]#.*/, "") }
                # 현재 값을 읽는 $(umask)와 그룹·기타 쓰기를 막는 값은 문제가 아니다.
                word == "umask" { gsub(/[$][(]umask[)]/, ""); gsub(/umask[[:space:]]+[0-7]?[0-7]?[2367][2367]([;&|)[:space:]]|$)/, "") }
                $0 ~ ("(^|[^[:alnum:]_])" word "([^[:alnum:]_]|$)") {
                    kind="found"
                    if (word == "TMOUT" && /(^|[^[:alnum:]_])(readonly|declare|typeset)[[:space:]]/) fixed=1
                }
                END { print fixed ? "fixed" : kind }
            ' "$name" 2>/dev/null); then
                kind=$other
            else
                kind=unread
            fi
            if [[ -n "$kind" ]]; then
                while IFS= read -r other; do printf '%s %s %s\n' "$other" "$kind" "$name"; done <<< "$where"
            fi
            [[ "$kind" != unread ]] || continue
            for index in ${next[@]+"${!next[@]}"}; do
                [[ "${next[index]}" == "$name" ]] || continue
                [[ $'\n'"${next_origins[index]}"$'\n' == *$'\n'"$where"$'\n'* ]] || next_origins[index]+=$'\n'"$where"
                continue 2
            done
            next+=("$name") next_origins+=("$where")
        done <<< "$rows"
        (( ${#next[@]} )) || return 0
        scan=("${next[@]}") origins=("${next_origins[@]}")
    done
}

# 1~600초 값이 실제로 적용되는지 확인하지 못하면 이유를 호출한 쪽의 unsure_list에 적는다.
linux_tmout_counts() {
    local rows kind index line display number value previous="" bad=false startup_mode locked=false elsewhere
    local -a paths=("$@") last_at=()
    rows=$(command_exec awk "$linux_source_name_awk"'
        BEGIN { for (i=1; i<ARGC; i++) file[ARGV[i]]=i }
        function finish_file(    i) {
            for (i=1; i<=n; i++) print (other ? "review" : type[i]), entry[i]
            if (n) print "last", idx, nr, last
            if (n && locked) print "locked", idx, nr
            if (n && type[n] == "ok" && unread) print "source", idx, unread
            if (n && type[n] == "ok" && broken) print "joined", idx, nr
            n=other=locked=stop=joined=loop=unread=broken=0
        }
        FNR == 1 { finish_file() }
        /^[[:space:]]*(#|$)/ { joined=0; next }
        { continued=joined; joined=/\\$/ }
        /(^|[;&|[:space:]])for[[:space:]]/ { loop=/profile[.]d/ }
        # 값을 정한 뒤 여기서 확인하지 않는 파일을 읽으면 값이 바뀔 수 있다.
        n && !locked && !unread {
            name=source_name($0)
            if ($0 ~ /(^|[;&|()[:space:]])eval([[:space:]]|$)/) unread=FNR
            else if (name != "" && !(name in file) && name !~ /[/]etc[/](bash[.])?bashrc$/ && !(name == "$i" && loop)) unread=FNR
        }
        { detail=file[FILENAME] " " FNR ": " $0 }
        /(^|[;&|()[:space:]])(exit|return)([;&|()[:space:]]|$)/ { stop=1 }
        /^[[:blank:]]*export[[:blank:]]+TMOUT([[:blank:]]+#.*)?[[:blank:]]*$/ {
            exported=detail
            next
        }
        /^[[:blank:]]*((export|readonly)[[:blank:]]+)?TMOUT=[0-9]+([[:blank:]]*;[[:blank:]]*export[[:blank:]]+TMOUT)?([[:blank:]]+#.*)?[[:blank:]]*$/ ||
        /^[[:blank:]]*(typeset|declare)[[:blank:]]+-(xr|rx)[[:blank:]]+TMOUT=[0-9]+([[:blank:]]+#.*)?[[:blank:]]*$/ {
            value=$0
            sub(/^[^=]*=/, "", value)
            sub(/[^0-9].*$/, "", value)
            entry[++n]=detail
            type[n]=(value+0 >= 1 && value+0 <= 600 ? "ok" : "out")
            if (stop || (locked && last != value)) print "uncertain", file[FILENAME], FNR
            unread=0; broken=continued
            if ($1 ~ /^(readonly|typeset|declare)$/) locked=1
            last=value; idx=file[FILENAME]; nr=FNR
            seen=1
            next
        }
        /^[[:blank:]]*readonly[[:blank:]]+TMOUT([[:blank:]]+#.*)?[[:blank:]]*$/ && n { locked=1; next }
        /(^|[^[:alnum:]_])TMOUT([^[:alnum:]_]|$)/ {
            print "review", detail; print "uncertain", file[FILENAME], FNR; seen=1
        }
        { other=1 }
        END { finish_file(); if (exported && !seen) print "review", exported }
    ' "$@" 2>/dev/null) || return 1
    elsewhere=$(linux_sourced_files TMOUT "$@")
    [[ -n "$rows$elsewhere" ]] || return 0
    while IFS=' ' read -r kind index line; do
        case "$kind" in
            "") continue ;;
            uncertain) bad=true; continue ;;
            locked)
                # 일반 사용자가 읽지 못하는 파일의 읽기 전용 값은 그 사용자에게 적용되지 않는다.
                linux_startup_hidden "${paths[index-1]}" || locked=true
                continue ;;
            source|joined)
                bad=true
                ciip_display_name display "${paths[index-1]}:$line"
                [[ "$kind" == joined ]] && value="앞 줄이 \\로 이어짐" || value="TMOUT 지정 뒤 다른 파일을 읽음"
                unsure_list+=$'\n'"  - $display ($value)"
                continue ;;
            last)
                number=${line%% *}
                value=${line#* }
                last_at[index]=$number
                if [[ ! "$value" =~ ^(0|[1-9][0-9]{0,8})$ ]] ||
                   [[ -n "$previous" && "$previous" != "$value" ]] ||
                   ! linux_tmout_standalone "${paths[index-1]}" "$number"; then
                    bad=true
                elif (( value >= 1 && value <= 600 )) && linux_startup_hidden "${paths[index-1]}"; then
                    ciip_display_name display "${paths[index-1]}"
                    unsure_list+=$'\n'"  - $display (권한 $startup_mode, 일반 사용자가 읽을 수 없음)"
                    continue
                fi
                previous="$value"
                continue ;;
        esac
        ciip_display_name display "${paths[index-1]}:$line"
        case "$kind" in
            ok) compliant=$((compliant+1)); ok_list+=$'\n'"  - $display" ;;
            out) out_of_range=$((out_of_range+1)); out_list+=$'\n'"  - $display" ;;
            review) complex=$((complex+1)); review_list+=$'\n'"  - $display" ;;
        esac
    done <<< "$rows"
    if [[ "$bad" == false && -n "$previous" ]]; then
        tmout_final="$previous"
    fi
    # 다른 파일의 값이 먼저 또는 나중에 적용될 수 있다.
    if [[ -n "$elsewhere" ]]; then
        while IFS=' ' read -r index line kind value; do
            # 읽기 전용 값과 같은 파일에서 나중에 다시 지정한 값은 바뀌지 않는다. 다른 파일의 읽기 전용 값이 먼저이면 다르다.
            [[ "$kind" == fixed ]] || { [[ "$locked" == false ]] && (( line > ${last_at[index]:-0} )); } || continue
            tmout_final=""
            ciip_display_name display "${paths[index-1]}:$line"
            ciip_display_name value "$value"
            [[ "$kind" == unread ]] && value="조회하지 못한 $value 파일을 읽음" || value="TMOUT이 있는 $value 파일을 읽음"
            unsure_list+=$'\n'"  - $display ($value)"
        done <<< "$elsewhere"
    fi
}

# 대입 직전까지가 완결된 셸 구문이어야 한다. -n은 전역 파일을 실행하지 않는다.
# 닫히지 않은 here-document는 종료 코드가 0이라도 경고가 남는다.
linux_tmout_standalone() {
    local diagnostics
    diagnostics=$(command_exec env -i LC_ALL=C PATH=/usr/bin:/bin "$BASH" -o pipefail -c '
        "$BASH" --noprofile --norc -n -- "$1" 2>&1 || exit 1
        head -n "$2" -- "$1" | "$BASH" --noprofile --norc -n 2>&1
    ' bash "$1" "$(($2 - 1))") && [[ -z "$diagnostics" ]]
}

# U-30: /etc/profile의 $2행 umask가 조건 없이 실행되고 로그인 셸에서 다시 바뀌지 않으면 0을 돌려준다.
# 인자: profile, 행 번호, profile.d, 홈의 시작 파일들. 파일을 실행하지 않고 읽기만 하며 확실하지 않으면 1이다.
linux_profile_umask_final() {
    local profile="$1" line="$2" directory="$3" etc="${1%/*}" reads file extra
    local -a homes=("${@:4}")
    local source_name="$linux_source_name_awk"
    reads=$(command_exec awk -v at="$line" -v directory="$directory" -v allowed=" $etc/bashrc $etc/bash.bashrc " "$source_name"'
        /^[[:space:]]*#/ { next }
        FNR < at && /(^|[;&|()[:space:]])(exit|return|exec)([;&|()[:space:]]|$)/ { bad=1 }
        FNR == at-1 && /\\$/ { bad=1 }
        FNR <= at { next }
        index($0, directory) { listed=1 }
        /(^|[;&|()[:space:]])(eval|exec)([[:space:]]|$)/ { bad=1 }
        {
            name=source_name($0)
            if (name == "$i") loop=1
            else if (name != "" && !index(allowed, " " name " ")) bad=1
        }
        END { if (bad || (loop && !listed)) exit 1; print (loop ? "loop" : "none") }
    ' "$profile" 2>/dev/null) && linux_tmout_standalone "$profile" "$line" || return 1

    # umask를 언급하거나, 여기서 확인하지 않는 파일을 읽거나, 문자열을 실행하면 다시 바뀔 수 있다.
    # 로그인 셸이 아닐 때만 실행되는 블록(RedHat 기본 bashrc)은 제외한다.
    linux_umask_untouched() {
        [[ -e "$1" || -L "$1" ]] || return 0
        command_exec awk -v allowed=" $2 " "$source_name"'
            /^[[:space:]]*#/ { next }
            !guard && /^[[:space:]]*if ! shopt -q login_shell[[:space:]]*;[[:space:]]*then([[:space:]]|$)/ {
                guard=1; indent=$0; sub(/if.*/, "", indent); next
            }
            guard == 1 && index($0, indent) == 1 && substr($0, length(indent)+1) ~ /^(fi|else|elif)([;[:space:]]|$)/ { guard=2 }
            guard == 1 { next }
            /umask/ { bad=1 }
            /(^|[;&|()[:space:]])eval([[:space:]]|$)/ && !/dircolors|lesspipe/ { bad=1 }
            { name=source_name($0); if (name != "" && !index(allowed, " " name " ")) bad=1 }
            END { exit bad }
        ' "$1" 2>/dev/null
    }
    if [[ "$reads" == loop ]]; then
        for file in "$directory"/*.sh "$directory"/sh.local; do
            linux_umask_untouched "$file" "" || return 1
        done
    fi
    for file in "$etc/bashrc" "$etc/bash.bashrc"; do
        linux_umask_untouched "$file" "" || return 1
    done
    for file in ${homes[@]+"${homes[@]}"}; do
        for extra in "$file" "${file%/*}/.bash_aliases" "${file%/*}"/.bashrc.d/*; do
            linux_umask_untouched "$extra" "~/.bashrc ~/.bash_aliases \$rc $etc/bashrc $etc/bash.bashrc $etc/bash_completion /usr/share/bash-completion/bash_completion" || return 1
        done
    done
}

linux_autologout() {
    local file display rows line token value last valid=false details="" startup_mode
    for file in "$@"; do
        [[ -e "$file" || -L "$file" ]] || continue
        ciip_display_name display "$file"
        if [[ ! -f "$file" ]] || ! rows=$(command_exec awk '
            { sub(/#.*/, "") }
            /(^|[;)[:space:]])unset[[:space:]]+autologout([[:space:];]|$)/ { print NR, 0; next }
            /(^|[;)[:space:]])set[[:space:]]+autologout([[:space:]]*=|[[:space:]]|$)/ {
                sub(/.*set[[:space:]]+autologout[[:space:]]*=?[[:space:]]*[(]?[[:space:]]*/, "")
                sub(/[[:space:]);].*/, "")
                print NR, ($0 == "" ? "unknown" : $0)
            }
        ' "$file" 2>/dev/null); then
            csh_unknown=true
            details+=$'\n'"  - $display (조회 실패)"
            continue
        fi
        [[ -n "$rows" ]] || continue
        while IFS=' ' read -r line token; do
            last="$token"
            ciip_display_name value "$last"
            details+=$'\n'"  - $display:$line autologout=$value"
        done <<< "$rows"
        # 같은 파일에서는 마지막 설정으로 판단한다. 파일 사이의 적용 순서는 추정하지 않는다.
        if [[ ! "$last" =~ ^[0-9]+$ ]]; then
            csh_unknown=true
        elif (( 10#$last < 1 || 10#$last > 10 )); then
            csh_problem="autologout $last"
        elif linux_startup_hidden "$file"; then
            csh_unknown=true
            details+=$'\n'"  - $display (권한 $startup_mode, 일반 사용자가 읽을 수 없음)"
        else
            valid=true
        fi
    done
    if [[ -z "$details" ]]; then
        csh_problem="autologout 미설정"
        command_result+=$'\n- autologout: 설정 없음'
    else
        command_result+=$'\n- autologout(분, 파일별 마지막 값 적용)'"$details"
        if [[ "$valid" == true && -n "$csh_problem" ]]; then
            csh_unknown=true
            command_result+=$'\n- autologout: 파일 간 적용 순서 확인 필요'
        fi
    fi
}

# 홈 파일은 실행하지 않고 TMOUT 언급 여부만 읽는다. 다른 설정이나 값은 수집하지 않는다.
linux_tmout_homes() {
    local accounts local_rows name home shell file display why="" checked=0
    local -a startup
    command_result+=$'\n- 확인 범위: 로컬 로그인 계정의 사용자 시작 파일. 외부 계정은 제외하며 사용자 시작 파일이 불러오는 다른 파일은 확인하지 않음'
    if (( EUID != 0 )); then
        command_result+=$'\n- 사용자 시작 파일: 확인 불가 (root 권한 필요)'
        return 1
    fi
    if ! accounts=$(command_exec awk -F: '
        /^($|#)/ { next }
        NF != 7 || !$1 || $3 !~ /^[0-9]+$/ { exit 1 }
        $7 !~ /\/(nologin|false|sync|shutdown|halt)$/ { print $1 ":::::" $6 ":" $7 }
    ' "$1" 2>/dev/null) || [[ -z "$accounts" ]] ||
       ! local_rows=$(ciip_filter_local_homes homes <<< "$accounts") || [[ "$local_rows" != "$accounts" ]]; then
        command_result+=$'\n- 사용자 시작 파일: 로컬 계정 또는 홈 파일시스템 확인 불가'
        return 1
    fi
    command_result+=$'\n- 홈 확인 대상: .bash_profile, .bash_login, .profile, .bashrc, .bash_aliases, .bashrc.d/*'
    while IFS=: read -r name _ _ _ _ home shell; do
        ciip_display_name display "$name ($shell, $home)"
        case "$shell" in
            */bash|*/ksh|*/ksh93|*/csh|*/tcsh) ;;
            */sh) [[ "$shell" -ef /bin/bash ]] || why="지원 여부 미확인 셸" ;;
            *) why="지원 여부 미확인 셸" ;;
        esac
        if [[ "$home" != /* || ! -d "$home" || ! -x "$home" || ! -r "$home" ]]; then
            why="홈 조회 불가"
        fi
        if [[ -n "$why" ]]; then
            command_result+=$'\n'"- 사용자 시작 파일: $display ($why)"
            return 1
        fi
        startup=("$home"/.bash_profile "$home"/.bash_login "$home"/.profile "$home"/.bashrc "$home"/.bash_aliases)
        if [[ -e "$home/.bashrc.d" || -L "$home/.bashrc.d" ]]; then
            if [[ -L "$home/.bashrc.d" || ! -d "$home/.bashrc.d" || ! -r "$home/.bashrc.d" || ! -x "$home/.bashrc.d" ]]; then
                command_result+=$'\n'"- 사용자 시작 파일: $display (.bashrc.d 확인 불가)"
                return 1
            fi
            startup+=("$home"/.bashrc.d/*)
        fi
        for file in "${startup[@]}"; do
            [[ -e "$file" || -L "$file" ]] || continue
            if [[ -L "$file" || ! -f "$file" || ! -r "$file" ]]; then
                why="일반 파일 여부 또는 읽기 권한 확인 필요"
            elif command_exec LC_ALL=C grep -F -c TMOUT -- "$file" >/dev/null 2>&1; then
                why="TMOUT 설정 확인 필요"
            elif [[ $? != 1 ]]; then
                why="조회 실패"
            fi
            if [[ -n "$why" ]]; then
                ciip_display_name display "$name ($file)"
                command_result+=$'\n'"- 사용자 시작 파일: $display ($why)"
                return 1
            fi
        done
        checked=$((checked+1))
    done <<< "$local_rows"
    command_result+=$'\n'"- 사용자 시작 파일: 로컬 로그인 계정 ${checked}개에서 TMOUT 재지정 없음"
}

linux_tmout_verdict() {
    linux_tmout_homes "$1" || return 0
    diagnosis_result="GOOD"
    status="양호"
    inspection_summary="전역 TMOUT이 ${tmout_final}초이며 확인한 로컬 계정의 세션 종료 설정이 기준에 맞습니다."
}
