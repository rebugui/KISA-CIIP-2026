#!/bin/bash
# U-30: vsFTP와 ProFTP 설정의 UMASK 판독 (Unix 5종 공용)

# 상위 디렉터리에 접근하지 못해 없는 것처럼 보이는 경로인지 확인한다.
unix_ftp_hidden() {
    local parent="${1%/*}"
    while [[ ! -e "$parent" && "$parent" == /?*/* ]]; do parent="${parent%/*}"; done
    [[ -d "$parent" && ! -x "$parent" ]]
}

# ProFTP 설정에서 구역, Umask, Include만 골라 Include를 제자리에 펼친다.
# 출력은 "위치<탭>종류<탭>내용"이다. 두 번째 인자부터는 이 파일을 읽어 들인 상위 파일이다.
unix_proftpd_rows() {
    local file="$1" display rows line kind text parent child IFS=$' \t\n'
    local -a children
    shift
    ciip_display_name display "$file"
    for parent in "$@"; do
        [[ "$file" -ef "$parent" ]] || continue
        printf '%s\tbad\tInclude 순환\n' "$display"
        return 0
    done
    if (( $# > 10 )) || [[ ! -f "$file" || ! -r "$file" ]] || ! rows="$(command_exec LC_ALL=C awk '
            # 주석은 따옴표 밖에서 단어가 #으로 시작할 때만 시작한다.
            function clean(s,    i,c,quoted,before) {
                before=" "
                for (i=1; i<=length(s); i++) {
                    c=substr(s,i,1)
                    if (c == "\"") quoted=!quoted
                    else if (c == "#" && !quoted && before ~ /[[:space:]]/) { s=substr(s,1,i-1); break }
                    before=c
                }
                sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s)
                return s
            }
            function row(kind,text) { print FNR "\t" kind "\t" text }
            {
                sub(/\r$/, ""); line=clean($0)
                held=joined; joined=(line ~ /\\$/)
                if (held || line == "") next
                name=tolower(line); sub(/[[:space:]].*/, "", name)
                rest=line; if (!sub(/^[^[:space:]]+[[:space:]]+/, "", rest)) rest=""
            }
            name ~ /^</ {
                kind=(name ~ /^<\//) ? "close" : "open"
                sub(/^<\/?/, "", name); sub(/>.*/, "", name)
                row(joined ? "bad" : kind, joined ? "이어진 줄 해석 불가" : name)
                next
            }
            name ~ /^(umask|include)([^[:alnum:]_]|$)/ {
                if (joined) { row("bad", "이어진 줄 해석 불가"); next }
                if (name != "umask" && name != "include") { row("bad", "문법 확인 필요"); next }
                if (name == "include") {
                    if (rest ~ /^"[^"]*"$/) rest=substr(rest, 2, length(rest)-2)
                    else if (rest ~ /[[:space:]"]/) rest=""
                    if (rest ~ /\\/) rest=""
                } else gsub(/[[:space:]]+/, " ", rest)
                row(name, rest)
            }
        ' "$file" 2>/dev/null)"; then
        printf '%s\tbad\t읽기 불가\n' "$display"
        return 0
    fi
    while IFS=$'\t' read -r line kind text; do
        case "$kind" in
            "") ;;
            include)
                [[ "$text" != */ ]] || text+='*'
                [[ ! -d "$text" ]] || text+='/*'
                parent="${text%/*}"
                if [[ "$text" != /* || "$parent" == *[*?[]* || ! -r "${parent:-/}" || ! -x "${parent:-/}" ]] ||
                   [[ "$text" != *[*?[]* && ! -e "$text" && ! -L "$text" ]]; then
                    printf '%s:%s\tbad\tInclude 대상 확인 필요\n' "$display" "$line"
                    continue
                fi
                IFS=""
                children=($text)
                IFS=$' \t\n'
                for child in "${children[@]}"; do
                    # 끊어진 링크도 넘겨 읽지 못한 사실을 남긴다.
                    [[ -f "$child" || -L "$child" ]] || continue
                    unix_proftpd_rows "$child" "$file" "$@"
                done ;;
            *) printf '%s:%s\t%s\t%s\n' "$display" "$line" "$kind" "$text" ;;
        esac
    done <<< "$rows"
}

# vsFTP 설정 하나의 local_umask와 계정별 설정 폴더를 "종류<탭>위치<탭>값"으로 출력한다.
# 같은 설정이 여러 번 나오면 마지막 값이 적용된다. 0으로 시작하지 않는 값은 10진수다.
unix_vsftpd_rows() {
    local display rows kind place value
    ciip_display_name display "$1"
    if [[ ! -f "$1" || ! -r "$1" ]] || ! rows="$(command_exec LC_ALL=C awk '

        function judge(v,    i,n,base) {
            base=(v ~ /^0/) ? 8 : 10
            if (v !~ /^[0-9]+$/ || (base == 8 && v ~ /[89]/) || length(v) > 9) return "unknown"
            for (i=1; i<=length(v); i++) n=n*base+substr(v,i,1)
            if (n > 511) return "unknown"
            return (int(n/2)%2 && int(n/16)%2) ? "safe" : "weak"
        }
        { sub(/\r$/, ""); sub(/^[[:space:]]+/, "") }
        /^user_config_dir[[:space:]]*=/ {
            sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]+$/, "")
            users=$0
            next
        }
        /^local_umask([^[:alnum:]_]|$)/ {
            at=FNR
            sub(/^local_umask[[:space:]]*/, "")
            if (!sub(/^=[[:space:]]*/, "")) broken=1
            sub(/[[:space:]]+#.*/, ""); sub(/[[:space:]]+$/, "")
            last=$0
        }
        END {
            if (users != "") print "users\t\t" users
            if (!at) exit
            note=(last ~ /^[1-9][0-9]*$/) ? ", 10진수" : ""
            print (broken ? "unknown" : judge(last)) "\t:" at "\t" (last == "" ? "값 없음" : last note)
        }
    ' "$1" 2>/dev/null)"; then
        printf 'unknown\t%s\t읽기 불가\n' "$display"
        return 0
    fi
    while IFS= read -r value; do
        [[ -n "$value" ]] || continue
        kind="${value%%$'\t'*}" value="${value#*$'\t'}"
        place="${value%%$'\t'*}" value="${value#*$'\t'}"
        printf '%s\t%s\t%s\n' "$kind" "$display$place" "$value"
    done <<< "$rows"
}

# 이름이 같은 계정이 있는지 확인한다. id는 숫자를 UID로도 해석하므로 숫자뿐인 이름은 결과의 계정 이름과 대조한다.
unix_ftp_account() {
    case "$1" in
        -*) return 1 ;;
        *[!0-9]*) command_exec id "$1" >/dev/null 2>&1 ;;
        *) [[ "$(command_exec id -un "$1" 2>/dev/null)" == "$1" ]] ;;
    esac
}

# 계정별 설정(user_config_dir)의 값은 해당 계정에서 주 설정보다 먼저 적용된다. 파일 이름이 계정 이름이다.
unix_vsftpd_user_rows() {
    local folder="$1" display file account kind place value
    [[ -e "$folder" || -L "$folder" ]] || unix_ftp_hidden "$folder" || return 0
    ciip_display_name display "$folder"
    if [[ "$folder" != /* || ! -d "$folder" || ! -r "$folder" || ! -x "$folder" ]]; then
        printf 'unknown\t%s\t계정별 설정 폴더 확인 불가\n' "$display"
        return 0
    fi
    for file in "$folder"/*; do
        [[ -f "$file" || -L "$file" ]] || continue
        account="${file##*/}"
        while IFS=$'\t' read -r kind place value; do
            case "$kind" in ""|users) continue ;; esac
            if [[ "$kind" == weak ]] && ! unix_ftp_account "$account"; then
                kind=unknown value+=", 계정 확인 불가"
            fi
            printf '%s\t%s\t%s\n' "$kind" "$place" "$value"
        done < <(unix_vsftpd_rows "$file")
    done
}

# 인자로 받은 vsFTP와 ProFTP 설정의 UMASK를 읽어 ftp_weak, ftp_unknown, ftp_details에 남긴다. 호출하는 쪽이 세 변수를 선언한다.
# 안전한 FTP 설정만으로 시스템 전체를 양호로 볼 수 없으므로 안전한 값은 표시만 한다.
audit_unix_ftp_umask() {
    local file rows kind place value display detail
    for file in "$@"; do
        ciip_display_name display "$file"
        if [[ ! -e "$file" && ! -L "$file" ]]; then
            unix_ftp_hidden "$file" || continue
            rows="unknown"$'\t'"$display"$'\t'"접근 거부"
        elif [[ ! -f "$file" || ! -r "$file" ]]; then
            rows="unknown"$'\t'"$display"$'\t'"읽기 불가"
        elif [[ "$file" == */vsftpd.conf ]]; then
            rows="$(unix_vsftpd_rows "$file")"
            if [[ "$rows" == users$'\t'* ]]; then
                value="${rows%%$'\n'*}"
                rows="${rows#"$value"}"
                rows="$(unix_vsftpd_user_rows "${value##*$'\t'}")$rows"
                rows="${rows#$'\n'}"
            fi
        else
            rows="$(unix_proftpd_rows "$file" | LC_ALL=C awk -F '\t' '
                function judge(v) {
                    if (v !~ /^[0-7]+$/ || length(v) > 4 || (length(v) == 4 && v !~ /^0/)) return "unknown"
                    return v ~ /[2367][2367]$/ ? "safe" : "weak"
                }
                BEGIN { zone=0; depth=0; conditional=0 }
                $2 == "bad" { print "unknown\t" $1 "\t" $3 }
                # 조건 블록(<IfModule> 등)은 별도 구역이 아니라 바깥 구역의 값을 조건에 따라 바꾼다.
                $2 == "open" {
                    block[++depth]=$3; outer[depth]=zone; opened[depth]=$1
                    if ($3 ~ /^if/) conditional++
                    else zone=++zones
                }
                $2 == "close" {
                    if (!depth || block[depth] != $3) { print "unknown\t" $1 "\t블록 짝 확인 필요"; next }
                    if ($3 ~ /^if/) conditional--
                    zone=outer[depth--]
                }
                $2 == "umask" {
                    n++; place[n]=$1; text[n]=$3; in_zone[n]=zone
                    count=split($3, part, /[[:space:]]+/)
                    first=judge(part[1]); second=(count > 1) ? judge(part[2]) : first
                    if (count < 1 || count > 2 || first == "unknown" || second == "unknown") state[n]="unknown"
                    else if (first == "safe" && second == "safe") { state[n]="safe"; safe_zone[zone]=1 }
                    else state[n]=conditional ? "unknown" : "weak"
                }
                END {
                    for (; depth > 0; depth--) print "unknown\t" opened[depth] "\t블록 짝 확인 필요"
                    for (i=1; i<=n; i++) {
                        if (state[i] == "weak" && (in_zone[i] in safe_zone)) state[i]="unknown"
                        print state[i] "\t" place[i] "\t" (text[i] == "" ? "값 없음" : text[i])
                    }
                }
            ' 2>/dev/null)" || rows="unknown"$'\t'"$display"$'\t'"읽기 불가"
        fi
        if [[ -z "$rows" ]]; then
            ftp_details+=$'\n'"- FTP UMASK: $display 설정 없음 (제품 기본값 적용)"
            continue
        fi
        while IFS=$'\t' read -r kind place value; do
            case "$kind" in
                safe) detail="- FTP UMASK 차단: $place ($value)" ;;
                weak) detail="- FTP UMASK 미차단: $place ($value)"; ftp_weak=$((ftp_weak + 1)) ;;
                *) detail="- FTP UMASK 확인 불가: $place ($value)"; ftp_unknown=$((ftp_unknown + 1)) ;;
            esac
            # 같은 파일을 여러 곳에서 읽어도 한 번만 표시한다.
            [[ "$ftp_details"$'\n' == *$'\n'"$detail"$'\n'* ]] || ftp_details+=$'\n'"$detail"
        done <<< "$rows"
    done
}

# FTP로 올린 파일에는 로그인 셸과 별개로 FTP 서버의 UMASK가 적용된다. 시스템 판정이 끝난 뒤 호출한다.
apply_unix_ftp_umask() {
    local ftp_weak=0 ftp_unknown=0 ftp_details=""
    audit_unix_ftp_umask "$@"
    command_result+="$ftp_details"
    if (( ftp_weak > 0 )); then
        if [[ "$diagnosis_result" == VULNERABLE ]]; then
            inspection_summary+=" FTP 서버의 UMASK도 쓰기 권한을 차단하지 않습니다."
        else
            inspection_summary="FTP 서버 설정의 UMASK가 그룹 또는 기타 사용자의 쓰기 권한을 차단하지 않습니다."
        fi
        diagnosis_result="VULNERABLE"
        status="취약"
    elif (( ftp_unknown > 0 )) && [[ "$diagnosis_result" == GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="FTP 서버 설정의 UMASK를 확인할 수 없습니다. vsFTP의 local_umask와 ProFTP의 Umask 값을 확인하세요."
    fi
}
