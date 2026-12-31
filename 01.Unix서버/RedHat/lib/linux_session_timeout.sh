#!/bin/bash
# 두 배포판의 U-12, U-14, U-30에서 쓰는 함수. 경로는 줄 단위 결과에 섞지 않고 인자 번호로 돌려준다.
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
# 종류는 found, fixed(읽기 전용 TMOUT, 나중에 실행될 수 있는 umask), unread(조회 실패), blind(대상을 정할 수 없음)다. 읽어 들인 파일이 다시 읽는 파일도 다섯 단계까지 본다.
# 변수·와일드카드·상대 경로로 적은 이름과 eval은 따라가지 않는다. 배포판 기본 구문과
# /usr의 패키지 파일, 홈의 개인 파일은 알리지 않는다. 그룹·기타 쓰기를 막는 umask는 출력하지 않는다.
linux_sourced_files() {
    local rules
    rules=$(<"${BASH_SOURCE[0]%/*}/startup_assignments.awk") || rules=""
    if [[ -z "$rules" ]]; then
        printf '1 0 error startup_assignments.awk\n'
        return 0
    fi
    local word="$1" rows index line name where kind round known=$'\n' other
    shift
    local -a scan=("$@") origins=() next next_origins
    for name in "$@"; do known+="$name"$'\n'; done
    for round in 1 2 3 4 5; do
        rows=$(command_exec awk -v word="$word" -v profile=/etc/profile "$rules"'
            BEGIN { for (i=1; i<ARGC; i++) file[ARGV[i]]=i }
            function blind(name) { if (word == "TMOUT" && FILENAME !~ /^\/usr\//) print file[FILENAME], start, "?" name }
            # for로 도는 변수는 목록의 이름을 하나씩 본다. profile.d의 시작 파일은 따로 검사한다.
            function target(name, depth,    k, count, item) {
                if (name ~ /^([$]HOME|[$][{]HOME[}]|~|[$][{]XDG_CONFIG_HOME:?-([$][{]?HOME[}]?|~)\/[.]config[}])\//) return
                if (depth && name ~ /\/profile[.]d\/([*][.]sh|sh[.]local)$/) return
                k=name
                if (gsub(/^[$][{]?|[}]?$/, "", k) && (k in list) && !depth) {
                    if (list[k] ~ /run-parts .*\/profile[.]d/) return
                    count=split(list[k], item, /[[:space:]]+/)
                    for (k=1; k<=count; k++) if (item[k] != "") target(item[k], 1)
                }
                else if (name ~ /^\// && name !~ /[$`*?[]/) print file[FILENAME], start, name
                else if (!depth && word != "TMOUT" && startup_profile(FILENAME,profile) && variable_source(name)) {
                    if (!(literal[k] in file)) print file[FILENAME], start, "?" name, literal[k]
                }
                else if (name !~ /^\/usr\//) blind(name)
            }
            FNR == 1 { held=""; split("", list); split("", literal); split("", assignments) }
            {
                if (held == "") start=FNR
                line=held $0; held=""
                if (line ~ /^[[:space:]]*#/) next
                # 주석은 다음 줄로 이어지지 않는다.
                if (!sub(/[[:space:]]#.*/, "", line) && sub(/\\$/, "", line)) { held=line; next }
                if (word=="TMOUT" && dynamic_setting(line, word)) print file[FILENAME], start, "?export"
                if (word=="PATH" && dynamic_setting(line, word)) print file[FILENAME], start, "?PATH"
                if (word!="TMOUT" && startup_profile(FILENAME,profile)) remember_literal(line, literal, assignments)
                if (match(line, /(^|[;&|[:space:]])for[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]+in[[:space:]]/)) {
                    name=substr(line, RSTART, RLENGTH); sub(/[[:space:]]+in[[:space:]]$/, "", name); sub(/.*[[:space:]]/, "", name)
                    text=substr(line, RSTART+RLENGTH); sub(/;.*/, "", text); gsub(/["\047]/, "", text)
                    list[name]=text
                }
                n=split(line, part, /[;&|()]+/)
                for (i=1; i<=n; i++) {
                    text=part[i]
                    while (sub(/^[[:space:]]*(then|do|else|elif|if|while|until|builtin|command|[!{]|function[[:space:]]+[^[:space:]]+|[A-Za-z_][A-Za-z0-9_]*=[^[:space:]"\047]*)[[:space:]]+/, "", text)) ;
                    if (text ~ /^[[:space:]]*\\?eval([[:space:]]|$)/ && line !~ /dircolors|lesspipe|locale-check|which_declare|bin\/sed -r -e .*export \\1=\\2/) blind("eval")
                    if (!sub(/^[[:space:]]*\\?([.]|source)[[:space:]]+/, "", text)) continue
                    if (text ~ /^"[^"]*"/) { sub(/^"/, "", text); sub(/".*/, "", text) }
                    else if (text ~ /^\047[^\047]*\047/) { sub(/^\047/, "", text); sub(/\047.*/, "", text) }
                    else sub(/[[:space:]<>].*/, "", text)
                    target(text, 0)
                    split("", literal)
                }
            }
        ' "${scan[@]}" 2>/dev/null) || { printf '1 0 error awk\n'; return 0; }
        next=() next_origins=()
        while IFS=' ' read -r index line name; do
            # 앞서 읽기에 성공한 경로만 다시 따라가 이번 줄도 출처로 남긴다.
            if [[ "$word" != TMOUT && "$name" == \?*' '/* ]]; then
                for other in ${next[@]+"${next[@]}"}; do
                    [[ "$other" == "${name#* }" ]] || continue
                    name="$other"
                    break
                done
                name=${name%% *}
            fi
            if [[ "$name" == \?* ]]; then
                where="$index $line"
                (( round == 1 )) || where="${origins[index-1]}"
                while IFS= read -r other; do printf '%s blind %s\n' "$other" "${name#?}"; done <<< "$where"
                continue
            fi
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
                # 함수, 별칭, trap 등에 든 umask는 나중에 실행되어 뒤의 값을 바꿀 수 있다.
                word == "umask" && (/[(][)]|PROMPT_COMMAND/ || /(^|[;&|{[:space:]])(function|alias|trap|exec)[[:space:]]/) { fixed=1 }
                END { print kind != "" && fixed ? "fixed" : kind }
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
    rows=$(command_exec awk -v profile=/etc/profile "$linux_source_name_awk"'
        BEGIN { for (i=1; i<ARGC; i++) file[ARGV[i]]=i }
        # 표준 profile.d 순회 전체가 맞아야 변수 이름을 파일 목록과 연결한다.
        function listed_loop(text,    ref, readtest, include) {
            gsub(/[ \t]*;[ \t]*/, ";", text)
            gsub(/[ \t]+/, " ", text)
            sub(/;$/, "", text)
            if (index(text, "for " var " in " profile ".d/*.sh;do ") != 1) return 0
            sub(/^[^;]*;do /, "", text)
            ref="$" var
            gsub("[$][{]" var "[}]", ref, text)
            gsub("\"[$]" var "\"", ref, text)
            sub(/^source /, ". ", text)
            sub(/ source /, " . ", text)
            readtest="[ -r " ref " ]"
            include=". " ref
            return text==include ";done" || text==readtest " && " include ";done" ||
                   text=="if " readtest ";then " include ";fi;done"
        }
        function finish_file(    i) {
            if (pending && !unread) unread=pending
            for (i=1; i<=n; i++) print (other ? "review" : type[i]), entry[i]
            if (n) print "last", idx, nr, last
            if (n && locked) print "locked", idx, nr
            if (n && type[n] == "ok" && unread) print "source", idx, unread
            if (n && type[n] == "ok" && broken) print "joined", idx, nr
            n=other=locked=stop=joined=loop=unread=broken=pending=unsafe=0
            block=var=""
        }
        FNR == 1 { finish_file() }
        /^[[:space:]]*(#|$)/ { joined=0; next }
        { continued=joined; joined=/\\$/ }
        FILENAME==profile {
            if (/GLOBIGNORE|shopt|(^|[ \t;])set[ \t]+-[^ \t]*f|(^|[ \t;])(declare|typeset|readonly)[ \t]/) unsafe=1
            text=$0; sub(/[ \t]+#.*/, "", text); sub(/^[ \t]+/, "", text); sub(/[ \t]+$/, "", text)
            if (!unsafe && !continued && text ~ /^for[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+in[ \t]/) {
                if (pending && !unread) unread=pending
                pending=0; block=""; var=$2
            }
            if (var!="") {
                block=block (block=="" || block ~ /;$/ ? "" : (block ~ /;[ \t]*(do|then)$/ ? " " : ";")) text
                if (length(block)>1024 || unsafe || var=="TMOUT") var=""
            }
        }
        /(^|[;&|[:space:]])for[[:space:]]/ { loop=/profile[.]d/ }
        # 값을 정한 뒤 여기서 확인하지 않는 파일을 읽으면 값이 바뀔 수 있다.
        n && !locked && !unread {
            name=source_name($0)
            if ($0 ~ /(^|[;&|()[:space:]])eval([[:space:]]|$)/) unread=FNR
            else if (name != "" && !(name in file) && name !~ /[/]etc[/](bash[.])?bashrc$/ && !(name == "$i" && loop)) {
                if (var!="" && (name=="$" var || name=="$" "{" var "}")) pending=FNR
                else unread=FNR
            }
        }
        var!="" && /(^|[; \t])done([; \t]|$)/ {
            if (pending && listed_loop(block)) { print "listed", file[FILENAME], pending; pending=0 }
            var=""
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
            listed)
                local member matched=false
                for member in "${paths[@]}"; do
                    [[ "$member" == /etc/profile.d/*.sh ]] || continue
                    if linux_startup_hidden "$member"; then
                        matched=false
                        break
                    fi
                    matched=true
                done
                if [[ "$matched" == false ]]; then
                    bad=true
                    ciip_display_name display "${paths[index-1]}:$line"
                    unsure_list+=$'\n'"  - $display (profile.d 파일 목록 또는 읽기 권한 확인 필요)"
                fi
                continue ;;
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
            [[ "$kind" != error ]] || return 1
            # 읽기 전용 값과 같은 파일에서 나중에 다시 지정한 값은 바뀌지 않는다. 다른 파일의 읽기 전용 값이 먼저이면 다르다.
            [[ "$kind" == fixed ]] || { [[ "$locked" == false ]] && (( line > ${last_at[index]:-0} )); } || continue
            # 대상을 모르는 파일은 양호만 막고, 이미 확인한 취약은 바꾸지 않는다.
            if [[ "$kind" == blind ]]; then
                [[ -n "$tmout_final" ]] && (( tmout_final >= 1 && tmout_final <= 600 )) || continue
            fi
            tmout_final=""
            ciip_display_name display "${paths[index-1]}:$line"
            ciip_display_name value "$value"
            case "$kind" in
                unread) value="조회하지 못한 $value 파일을 읽음" ;;
                blind) if [[ "$value" == export ]]; then value="명령 치환으로 지정하는 TMOUT 확인 필요"
                       else value="확인할 수 없는 대상을 읽거나 실행함: $value"; fi ;;
                *) value="TMOUT이 있는 $value 파일을 읽음" ;;
            esac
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

# U-30: 로그인할 때 그룹이나 기타 사용자의 쓰기를 허용할 수 있는 pam_umask 행을 "파일:행"으로 출력한다.
# umask= 값이 약하거나, 개인 그룹(계정과 이름이 같은 기본 그룹) 사용자의 그룹 쓰기를 허용하는 행이 해당한다.
# pam_umask가 있으면 계정 설명(GECOS)의 umask= 값이 가장 나중에 적용되므로 약한 값을 "passwd (계정)"으로 출력한다.
# 인자는 플랫폼, login.defs, os-release, passwd, PAM 파일들이다. PAM 파일이 포함하는 파일도 본다. 배포판별 규칙은 실제 로그인으로 확인했다.
#   RedHat, Debian 12, Ubuntu 22.04: usergroups 옵션이 있을 때만 허용한다.
#   그 밖의 Debian: nousergroups 옵션이 없으면 허용한다(Debian 13, Ubuntu 24.04).
#   Ubuntu: login.defs에 UMASK가 있으면 USERGROUPS_ENAB을 옵션보다 먼저 따른다.
linux_umask_usergroups() {
    local platform="$1" defs="$2" release="$3" passwd="$4" file enabled="" distro="" optin=0 index rows row name active=0
    shift 4
    local -a files=("$@")
    if [[ "$platform" == Debian ]]; then
        command_exec awk -F= '{ gsub(/["\047]/, "") } $1 == "ID" { id=$2 } $1 == "VERSION_ID" { version=$2 }
            END { exit (id " " version) !~ /^(debian 12|ubuntu 22[.]04)$/ }' "$release" 2>/dev/null && optin=1
        distro=$(command_exec awk -F= '$1 == "ID" { gsub(/["\047]/, "", $2); print $2; exit }' "$release" 2>/dev/null) || distro=""
        [[ "$distro" != ubuntu ]] || enabled=$(command_exec awk '
            $1 == "UMASK" { mask=1 }
            $1 == "USERGROUPS_ENAB" { value=tolower($2); if (value == "yes" || state == "") state=value }
            END { if (mask) print state }
        ' "$defs" 2>/dev/null) || enabled=""
    fi
    for ((index=0; index<${#files[@]}; index++)); do
        file=${files[index]}
        [[ -e "$file" ]] || continue
        if [[ ! -r "$file" ]]; then printf '%s (읽기 불가)\n' "$file"; continue; fi
        rows=$(command_exec awk -v platform="$platform" -v enabled="$enabled" -v optin="$optin" '
            { sub(/#.*/, "") }
            # 줄 끝의 \로 이어진 행은 첫 행 번호로 한 번에 본다.
            held == "" { start=FNR }
            sub(/\\[[:space:]]*$/, " ") { held=held $0; next }
            { $0=held $0; held="" }
            $1 == "@include" { print "include " $2; next }
            $1 ~ /^-?session$/ && tolower($2) ~ /^(include|substack)$/ { print "include " $3; next }
            $1 !~ /^-?session$/ || !match($0, /(^|[\/[:space:]])pam_umask[.]so([[:space:]]|$)/) { next }
            {
                options=" " substr($0, RSTART+RLENGTH) " "; gsub(/[[:space:]]/, " ", options); options=tolower(options)
                on=(options ~ / usergroups /); off=(options ~ / nousergroups /)
                print "active"
                if (platform != "Debian") open=on
                else if (options !~ / umask=/ && enabled == "yes") open=1
                else if (options !~ / umask=/ && enabled == "no") open=0
                else open=(on || (!off && !optin))
                if (match(options, / umask=[^ ]*/) && substr(options, RSTART+7, RLENGTH-7) !~ /^[0-7]?[0-7]?[2367][2367]$/) open=1
                if (open) print "open " FILENAME ":" start
            }
        ' "$file" 2>/dev/null) || { printf '%s (읽기 불가)\n' "$file"; continue; }
        while IFS= read -r row; do
            case "$row" in
                active) active=1 ;;
                "open "*) printf '%s\n' "${row#open }" ;;
                "include "*)
                    row=${row#include }
                    [[ "$row" == /* ]] || row="${file%/*}/$row"
                    for name in "${files[@]}"; do [[ "$name" != "$row" ]] || continue 2; done
                    files+=("$row") ;;
            esac
        done <<< "$rows"
    done
    (( active )) || return 0
    command_exec awk -F: '$7 !~ /\/(nologin|false)$/ {
        count=split($5, item, ",")
        for (i=1; i<=count; i++) if (tolower(item[i]) ~ /^umask=/ && tolower(item[i]) !~ /^umask=[0-7]?[0-7]?[2367][2367]$/) { print FILENAME " (" $1 ")"; next }
    }' "$passwd" 2>/dev/null || printf '%s (읽기 불가)\n' "$passwd"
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
    local accounts local_rows name home shell file display why="" checked=0 rules line
    rules=$(<"${BASH_SOURCE[0]%/*}/startup_assignments.awk") || return 1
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
            elif ! line=$(command_exec LC_ALL=C awk "$rules"'
                /TMOUT/ { print NR; exit }
                { sub(/(^|[ \t])#.*/, "") }
                dynamic_setting($0, "TMOUT") { print NR; exit }
            ' "$file" 2>/dev/null); then
                why="조회 실패"
            elif [[ -n "$line" ]]; then
                command_read_files "$file"
                why="${line}행 TMOUT 설정 확인 필요"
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

# root가 로그인할 때 읽는 설정 파일에서 PATH의 앞이나 중간에 현재 디렉터리를 넣는 줄을 찾는다.
# 찾은 줄은 path_dot_rows에, 읽지 못한 파일은 path_dot_unread에 적는다. 절대 경로로 읽어 들이는 다른 파일도 보며,
# 변수로 적은 파일 이름은 따라가지 않는다. 앞이나 중간의 변수가 이 파일들에서 비어 있거나 정해지지 않으면 현재 디렉터리로 본다.
linux_path_dot_files() {
    local row home shell file found display index line kind
    path_dot_rows="" path_dot_unread="" path_uncertain=""
    row=$(command_exec awk -F: '$1 == "root" { print $6 ":" $7; exit }' /etc/passwd 2>/dev/null) || row=""
    home=${row%%:*} shell=${row#*:}
    home=${home:-/root}
    home=${home%/}
    local -a readable=() files=(/etc/environment /etc/profile /etc/profile.d/*.sh /etc/profile.d/sh.local /etc/bash.bashrc /etc/bashrc
        "$home/.bash_profile" "$home/.bash_login" "$home/.profile" "$home/.bashrc" "$home/.bash_aliases" "$home"/.bashrc.d/* "$home/.kshrc")
    [[ "$shell" != *csh ]] || files+=(/etc/csh.cshrc /etc/csh.login /etc/profile.d/*.csh /etc/profile.d/csh.local
        "$home/.tcshrc" "$home/.cshrc" "$home/.login")
    for file in "${files[@]}"; do
        [[ -f "$file" ]] || continue
        if [[ -r "$file" ]]; then readable+=("$file"); continue; fi
        ciip_display_name display "$file"
        path_dot_unread+="${path_dot_unread:+, }$display"
    done
    (( ${#readable[@]} )) || return 0
    while IFS=' ' read -r index line kind file; do
        [[ -n "$file" ]] || continue
        if [[ "$kind" == error ]]; then path_dot_unread+=" 판독 규칙 확인 불가"; continue; fi
        if [[ "$kind" == blind ]]; then
            ciip_display_name display "${readable[index-1]}:$line"
            if [[ "$file" == PATH ]]; then display+=" (PATH 대입값 확인 필요)"
            else display+=" (읽는 파일 확인 필요)"; fi
            path_uncertain+=$'\n'"  - $display"
            continue
        fi
        for row in "${readable[@]}"; do [[ "$row" != "$file" ]] || continue 2; done
        if [[ "$kind" != unread ]]; then readable+=("$file"); continue; fi
        ciip_display_name display "$file"
        [[ ", $path_dot_unread, " == *", $display, "* ]] || path_dot_unread+="${path_dot_unread:+, }$display"
    done < <(linux_sourced_files PATH "${readable[@]}")
    command_read_files "${readable[@]}"
    if ! found=$(command_exec awk '
            BEGIN { for (i=1; i<ARGC; i++) position[ARGV[i]]=i-1 }
            function current(name) { return name == "" || name ~ /^[.](\/+[.]?)*$/ }
            # 맨 뒤의 현재 디렉터리는 다른 곳에서 PATH 뒤에 경로를 더 붙일 때만 중간이 된다.
            function record(last) {
                if (hits && hit_file[hits] == file && hit_line[hits] == start && !hit_last[hits]) return
                hits++; hit_file[hits]=file; hit_line[hits]=start; hit_text[hits]=source; hit_last[hits]=last
            }
            function check(n, name,    i, middle, last) {
                for (i=1; i<=n; i++) {
                    if (current(element[i])) { if (i == 1 || i < n) middle=1; else last=1 }
                    # 값이 비면 빈 요소가 되는 변수는 끝에서 다시 본다.
                    else if (n > 1 && i < n && element[i] ~ /^[$][A-Za-z_][A-Za-z0-9_]*$/ && element[i] !~ /^[$](PATH|path|HOME)$/) {
                        maybe++; maybe_name[maybe]=substr(element[i], 2)
                        maybe_file[maybe]=file; maybe_line[maybe]=start; maybe_text[maybe]=source
                    }
                    if (i < n && element[i] == name && element[i+1] !~ /[$]1/) { appends++; append_file[appends]=file; append_line[appends]=start }
                }
                if (middle) record(0); else if (last) record(1)
            }
            # 따옴표를 벗기고 따옴표 밖의 공백이나 구분자에서 끝낸다.
            function word(text,    i, c, quote, value) {
                for (i=1; i<=length(text); i++) {
                    c=substr(text, i, 1)
                    if (c == "\\" && quote != "\047") value=value substr(text, ++i, 1)
                    else if (quote != "") { if (c == quote) quote=""; else value=value c }
                    else if (c == "\"" || c == "\047") quote=c
                    else if (c ~ /[[:space:];&|()]/) break
                    else value=value c
                }
                return value
            }
            # 값 뒤에 다른 명령이 있으면 1이다. 다른 대입, 줄 이음, PATH를 남길 수 있는 내장 명령은 제외한다.
            function single(text,    i, c, quote, name) {
                for (i=1; i<=length(text); i++) {
                    c=substr(text, i, 1)
                    if (c == "\\" && quote != "\047") i++
                    else if (quote != "") { if (c == quote) quote="" }
                    else if (c == "\"" || c == "\047") quote=c
                    else if (c ~ /[[:space:];&|()]/) break
                }
                text=substr(text, i)
                while (sub(/^[[:space:]]*([0-9]*[<>]+&?[[:space:]]*[^[:space:];&|()]+|(builtin|command)[[:space:]])/, "", text)) ;
                sub(/^[[:space:]]+/, "", text)
                if (text ~ /^("export"|\047export\047)[[:space:]]+PATH([[:space:];&|]|$)/) return 0
                name=text; sub(/[^A-Za-z0-9_].*/, "", name)
                return text ~ /^[A-Za-z0-9_.\/"\047]/ && text !~ /^["\047][$]/ && !(name in exports) && text !~ /^[A-Za-z_][A-Za-z0-9_]*[+]?=/ && text !~ /^(export|readonly|declare|typeset|eval|exec|source|[.]|setenv)([[:space:]]|$)/
            }
            # 화면에 출력하는 문자열은 설정이 아니다.
            function without_echo(text,    out, i, c, quote) {
                while (match(text, /(^|[;&|({[:space:]])(echo|printf)[[:space:]]/)) {
                    out=out substr(text, 1, RSTART); text=substr(text, RSTART+RLENGTH); quote=""
                    for (i=1; i<=length(text); i++) {
                        c=substr(text, i, 1)
                        if (c == "\\" && quote != "\047") i++
                        else if (quote != "") { if (c == quote) quote="" }
                        else if (c == "\"" || c == "\047") quote=c
                        else if (c ~ /[;&|)]/) break
                    }
                    text=substr(text, i)
                }
                return out text
            }
            FNR == 1 { held=function_name="" }
            {
                # 줄 끝의 \ 뒤에 이어지는 행은 한 행으로 보고 첫 행 번호로 적는다.
                if (held == "") start=FNR
                $0=held $0; held=""
                if ($0 !~ /(^|[[:space:]])#/ && sub(/\\$/, "")) { held=$0; next }
                file=position[FILENAME]
                source=$0; sub(/^[[:space:]]+/, "", source)
                sub(/(^|[[:space:]])#.*/, "")
                while (match($0, /[$][{][A-Za-z_][A-Za-z0-9_]*[}]/)) $0=substr($0, 1, RSTART) substr($0, RSTART+2, RLENGTH-3) substr($0, RSTART+RLENGTH)
                # 명령 치환이 PATH에 현재 디렉터리를 붙이는 경우
                if (/(^|[;&|({[:space:]"\047])PATH=[^;]*([$][(]|`).*[:"\047][.](\/?[:"\047]|\/?$)/) record(0)
                # 첫 인자를 PATH에 붙이는 함수에 현재 디렉터리를 주는 경우
                if (match($0, /^[[:space:]]*(function[[:space:]]+[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[(][)])/)) {
                    function_name=substr($0, RSTART, RLENGTH); sub(/^[[:space:]]*(function[[:space:]]+)?/, "", function_name); sub(/[[:space:]]*[(].*/, "", function_name)
                }
                if (function_name != "" && /PATH=[^;]*[$][1@*]/) adds[function_name]=1
                if (function_name != "" && /(export|declare|typeset)[[:space:]].*PATH/) exports[function_name]=1
                count=split($0, part, /[;&|(){}]+/)
                for (i=1; i<=count; i++) {
                    split(part[i], element, /[[:space:]]+/); k=(element[1] == "" ? 2 : 1)
                    if (element[k] in adds && element[k] != "pathmunge" && part[i] ~ /[[:space:]]["\047]?[.]\/?["\047]?([[:space:]]|$)/) record(0)
                }
                text=$0
                while (match(text, /(^|[;&|({[:space:]"\047])[A-Za-z_][A-Za-z0-9_]*=["\047]?[^"\047[:space:];&|)]/)) {
                    value=substr(text, RSTART, RLENGTH); sub(/=.*/, "", value); sub(/^[^A-Za-z_]/, "", value)
                    filled[value]=1; text=substr(text, RSTART+RLENGTH)
                }
                # export "PATH=..."와 eval "PATH=..."는 따옴표 안의 대입이다.
                while (match($0, /(export|eval|declare|typeset|readonly)[[:space:]]+(-[A-Za-z]+[[:space:]]+)*["\047]PATH=/))
                    $0=substr($0, 1, RSTART+RLENGTH-7) "PATH=" substr($0, RSTART+RLENGTH-6, 1) substr($0, RSTART+RLENGTH)
                # 변수와 명령 치환 안의 콜론은 PATH의 구분자가 아니다.
                while (gsub(/[$][{][^{}]*[}]/, "V")) ;
                while (gsub(/[$][(][^()]*[)]/, "V")) ;
                gsub(/`[^`]*`/, "V")
                text=$0
                if (match(text, /(^|[;[:space:]])set[[:space:]]+path[[:space:]]*=[[:space:]]*[(]/)) {
                    text=substr(text, RSTART+RLENGTH); sub(/[)].*/, "", text); gsub(/["\047]/, "", text)
                    check(split(text, element), "$path")
                    next
                }
                # RedHat의 pathmunge는 경로를 앞에, after를 주면 뒤에 붙인다.
                while (match(text, /(^|[;&|[:space:]])pathmunge[[:space:]]+/)) {
                    text=substr(text, RSTART+RLENGTH); value=word(text)
                    if (value == "") continue
                    if (text ~ /^[^;&|]*[[:space:]]after([;&|[:space:]]|$)/) { element[1]="$PATH"; element[2]=value }
                    else { element[1]=value; element[2]="$PATH" }
                    check(2, "$PATH")
                }
                text=without_echo($0)
                while (match(text, /(^|[;&|({[:space:]])(PATH[+]?=|setenv[[:space:]]+PATH[[:space:]]+)/)) {
                    append=substr(text, RSTART, RLENGTH) ~ /[+]=$/
                    before=substr(text, 1, RSTART); sub(/.*[;&|({]/, "", before)
                    text=substr(text, RSTART+RLENGTH)
                    value=word(text)
                    if (value == "") continue
                    # 뒤에 명령이 이어지면 그 명령에만 쓰는 값이다.
                    if (before !~ /(export|declare|typeset|readonly|setenv|eval)[[:space:]]/ && single(text)) continue
                    if (append) value="$PATH" value
                    check(split(value, element, ":"), "$PATH")
                }
            }
            END {
                for (i=1; i<=maybe; i++) {
                    if (maybe_name[i] in filled) continue
                    print maybe_file[i] ":" maybe_line[i] "행 " maybe_text[i] " ($" maybe_name[i] " 값 확인 필요)"
                }
                for (i=1; i<=hits; i++) {
                    shown=!hit_last[i]
                    for (k=1; k<=appends && !shown; k++) {
                        # 같은 파일은 줄 순서, /etc/environment와 /etc/profile은 먼저 실행되는 순서를 따른다.
                        if (append_file[k] == hit_file[i]) shown=(append_line[k] > hit_line[i])
                        else shown=(append_file[k] > hit_file[i] || ARGV[append_file[k]+1] !~ /\/(environment|profile)$/)
                    }
                    if (shown) print hit_file[i] ":" hit_line[i] "행 " hit_text[i] (hit_last[i] ? " (뒤에 다른 경로가 붙음)" : "")
                }
            }
        ' "${readable[@]}" 2>/dev/null); then
        path_dot_unread+="${path_dot_unread:+, }PATH 설정 검색 실패"
        return 0
    fi
    while IFS= read -r row; do
        [[ -n "$row" ]] || continue
        ciip_display_name display "${readable[${row%%:*}]} ${row#*:}"
        path_dot_rows+=$'\n'"  - $display"
    done <<< "$found"
}
