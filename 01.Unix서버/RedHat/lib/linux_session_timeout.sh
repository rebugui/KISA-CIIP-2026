#!/bin/bash
# 두 배포판의 U-12에서 쓰는 집계. 경로는 줄 단위 결과에 섞지 않고 인자 번호로 돌려준다.
linux_tmout_counts() {
    local rows kind index line display number value previous="" bad=false
    local -a paths=("$@")
    rows=$(command_exec awk '
        BEGIN { for (i=1; i<ARGC; i++) file[ARGV[i]]=i }
        function finish_file(    i) {
            for (i=1; i<=n; i++) print (other ? "review" : type[i]), entry[i]
            if (n) print "last", idx, nr, last
            n=other=locked=stop=0
        }
        FNR == 1 { finish_file() }
        /^[[:space:]]*(#|$)/ { next }
        { detail=file[FILENAME] " " FNR ": " $0 }
        /(^|[;&|()[:space:]])(exit|return)([;&|()[:space:]]|$)/ { stop=1 }
        /^[[:blank:]]*export[[:blank:]]+TMOUT([[:blank:]]+#.*)?[[:blank:]]*$/ {
            exported=detail
            next
        }
        /^[[:blank:]]*((export|readonly)[[:blank:]]+)?TMOUT=[0-9]+([[:blank:]]+#.*)?[[:blank:]]*$/ {
            value=$0
            sub(/^[^=]*=/, "", value)
            sub(/[^0-9].*$/, "", value)
            entry[++n]=detail
            type[n]=(value+0 >= 1 && value+0 <= 600 ? "ok" : "out")
            if (stop || (locked && last != value)) print "uncertain", file[FILENAME], FNR
            if ($1 == "readonly") locked=1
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
    [[ -n "$rows" ]] || return 0
    while IFS=' ' read -r kind index line; do
        case "$kind" in
            uncertain) bad=true; continue ;;
            last)
                number=${line%% *}
                value=${line#* }
                if [[ ! "$value" =~ ^(0|[1-9][0-9]{0,8})$ ]] ||
                   [[ -n "$previous" && "$previous" != "$value" ]] ||
                   ! linux_tmout_standalone "${paths[index-1]}" "$number"; then
                    bad=true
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

linux_autologout() {
    local file display rows line token value last valid=false details=""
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
