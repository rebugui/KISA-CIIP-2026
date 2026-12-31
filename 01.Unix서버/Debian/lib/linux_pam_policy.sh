#!/bin/bash
# 기존 양호 판정에서만 정책 행에 도달하지 않는 경로를 확인한다.
review_pam_policy() {
    local stack=$1 file finding
    [[ "$diagnosis_result" == GOOD ]] || return 0
    shift
    for file in "$@"; do
        # pam_rows처럼 주석과 이음을 처리하되 원본 시작 줄 번호를 보존한다.
        if ! finding=$(command_exec awk -v stack="$stack" '
            # 옵션을 뺀 모든 조건이 허용된 세 단어 조합이어야 한다.
            function ordinary(args,    a,n,j,op,v,low,excluded) {
                n=split(args,a," ")
                if (!n || n%3) return 0
                low=1
                for (j=1; j<=n; j+=3) {
                    op=a[j+1]; v=a[j+2]
                    if (a[j]=="user" && op ~ /^(!=|notin|notingroup)$/) continue
                    if (a[j]!="uid" || v !~ /^[0-9]+$/) return 0
                    if (op=="ne" || op=="!=") { excluded[sprintf("%.0f",v)]=1; continue }
                    if (op=="gt" || op==">") v++
                    else if (op!="ge" && op!=">=") return 0
                    if (v+0 > low) low=v+0
                }
                # 여러 조건의 하한과 제외값을 함께 만족하는 Linux UID가 있는지 본다.
                while (low < 4294967295 && (sprintf("%.0f",low) in excluded)) low++
                return n==3 || low < 4294967295
            }
            {
                if (held == "") start=NR
                sub(/#.*/, "")
                if (sub(/\\[[:space:]]*$/, " ")) { held=held $0; next }
                $0=held $0
                held=""
                sub(/^-/, "", $1)
                if (tolower($1) != stack) next
                ctl=tolower($2)
                i=3
                while (ctl ~ /^\[/ && ctl !~ /\]$/ && i<=NF) ctl=ctl " " tolower($(i++))
                permit_done=(ctl ~ /(\[| )success=done( |\])/)
                finish=(ctl=="sufficient")
                if (ctl ~ /^\[.*\]$/) {
                    sub(/^\[ +/, "[", ctl)
                    sub(/ +\]$/, "]", ctl)
                    gsub(/ *= */, "=", ctl)
                    if (ctl=="[default=ignore success=1]") ctl="[success=1 default=ignore]"
                    if (ctl ~ /(\[| )success=done( |\])/) {
                        # sufficient의 표준 확장형에서 갱신 처리 속성 하나만 허용한다.
                        actions=" " substr(ctl,2,length(ctl)-2) " "
                        sub(/ new_authtok_reqd=done /, " ", actions)
                        finish=(actions==" success=done default=ignore " || actions==" default=ignore success=done ")
                    }
                }
                mod=$i
                sub(/^.*\//, "", mod)
                args=""
                for (i++; i<=NF; i++) {
                    if ($i ~ /^(quiet|quiet_fail|quiet_success|debug|audit)$/) continue
                    args=args (args=="" ? "" : " ") $i
                }
                policy=""
                if (stack=="auth" && mod ~ /^pam_(faillock|tally2?)[.]so$/) policy="잠금"
                if (stack=="password") {
                    if (mod ~ /^pam_(pwquality|cracklib)[.]so$/ && ctl ~ /^(required|requisite)$/) policy="복잡성"
                    if (mod=="pam_pwhistory.so" || (mod=="pam_unix.so" && args ~ /(^| )remember=/)) policy="비밀번호 기억"
                }
                if (policy != "") {
                    if (early && !reason) reason=early " " source " 성공 시 " start "행 " policy " 검사 생략 가능"
                    if (jump) skipped[$0]=jump " pam_succeed_if.so 조건에 따라 " start "행 " policy " 검사 생략 가능"
                    else present[$0]=1
                }
                jump=0
                # 기존 pam_permit의 명시적 성공 종료 판정도 유지한다.
                if (mod=="pam_permit.so" && (finish || permit_done)) {
                    early=start; source=mod
                }
                if (mod!="pam_succeed_if.so") next
                if (finish && ordinary(args)) {
                    early=start; source=mod
                }
                if (stack=="password" && ctl=="[success=1 default=ignore]" && args ~ /^user = [^ ]+$/) jump=start
            }
            END {
                if (reason) print reason
                else for (key in skipped) if (!(key in present)) { print skipped[key]; break }
            }
        ' "$file" 2>/dev/null); then
            finding="조회 실패"
        fi
        if [[ -n "$finding" ]]; then
            command_result+=$'\n'"- $file:$finding"
            diagnosis_result=MANUAL
            status=수동진단
            inspection_summary="PAM 처리 순서에 따라 정책이 적용되지 않을 수 있습니다. 설정을 확인하세요."
        fi
    done
}

# 설정 파일에서 enforce_for_root를 찾는다. 이 옵션은 값과 대소문자에 관계없이 이름만 있으면 켜진다.
root_option_in_file() {
    command_exec grep -Eiq '^[[:space:]]*enforce_for_root([[:space:]=#]|$)' "$1" 2>/dev/null
}

# 복잡성을 root에게도 강제하는지 "상태<탭>근거"로 출력한다. 점검이 값을 읽은 첫 행을 기준으로 한다.
root_quality_state() {
    local conf="$1" lines="$2" rows first file display dropin_unknown=false found=""
    local control='^[[:space:]]*password[[:space:]]+(required|requisite' module='[[:space:]]+[^[:space:]]*pam_(pwquality|cracklib)[.]so([[:space:]]|$)'
    local option='[[:space:]]\[?enforce_for_root([]=[:space:]]|$)'
    local -a pwquality_files=()
    first="$(grep -E -m 1 "${control})${module}" <<< "$lines")" || return 0
    if grep -Eiq "$option" <<< "$first"; then
        printf 'yes\tPAM 인자\n'
        return 0
    fi
    if [[ "$first" == *pam_pwquality.so* && "$first" != *[[:space:]]conf=* ]]; then
        pwquality_file_list "$conf"
        for file in ${pwquality_files[@]+"${pwquality_files[@]}"}; do
            ! root_option_in_file "$file" || found="$file"
        done
        if [[ -n "$found" ]]; then
            ciip_display_name display "$found"
            printf 'yes\t%s\n' "$display"
            return 0
        fi
        if [[ "$dropin_unknown" == true || ( ( -e "$conf" || -L "$conf" ) && ( ! -f "$conf" || ! -r "$conf" ) ) ||
              ( -d "${conf%/*}" && ! -x "${conf%/*}" ) ]]; then
            printf 'unknown\t%s 조회 실패\n' "$conf"
            return 0
        fi
    elif [[ "$first" == *[[:space:]]conf=* ]]; then
        printf 'unknown\tconf=로 지정한 설정 확인 필요\n'
        return 0
    fi
    rows="$(grep -E "${control}|\\[[^]]*\\])${module}" <<< "$lines")" || rows=""
    if grep -Eiq "$option" <<< "$rows"; then
        printf 'unknown\t다른 행에만 있음\n'
    else
        printf 'no\t\n'
    fi
}

# 비밀번호 기억을 root에게도 강제하는지 "상태<탭>근거"로 출력한다. 4회 이상을 정할 수 있는 pam_pwhistory 행만 본다.
# pam_unix의 remember는 root가 바꿀 때 적용되지 않으며 켤 수 있는 옵션도 없다.
root_history_state() {
    local default="$1" lines="$2" line conf display state="" note="" explicit count
    local re='^[[:space:]]*password[[:space:]]+(required|requisite|sufficient|\[[^]]*\])[[:space:]]+[^[:space:]]*pam_(pwhistory|unix)[.]so([[:space:]]|$)'
    local option='[[:space:]]\[?enforce_for_root([]=[:space:]]|$)'
    while IFS= read -r line; do
        [[ "$line" =~ $re ]] || continue
        if [[ "${BASH_REMATCH[2]}" == unix ]]; then
            [[ "$line" == *[[:space:]]remember=* && -z "$state" ]] || continue
            state=no note="pam_unix의 remember는 root에게 강제할 수 없음"
            continue
        fi
        # 대괄호로 묶은 경로에는 공백이 들어갈 수 있어 어느 파일을 읽는지 정하지 않는다.
        if [[ "$line" == *"[conf="* ]]; then state=unknown note="conf=로 지정한 설정 확인 필요"; continue; fi
        conf="$default" explicit=false count=""
        if [[ "$line" =~ [[:space:]]conf=([^[:space:]]*) ]]; then conf="${BASH_REMATCH[1]}" explicit=true; fi
        # 기억 횟수는 PAM 인자가 설정 파일보다 우선한다. 4회 미만인 행의 강제 옵션은 세지 않는다.
        if [[ "$line" =~ [[:space:]]remember=([0-9]+)([[:space:]]|$) ]]; then
            count="${BASH_REMATCH[1]}"
        elif [[ -f "$conf" && -r "$conf" ]]; then
            count="$(command_exec awk '{ sub(/#.*/, ""); sub(/=/, " ") } tolower($1) == "remember" { v = ($2 ~ /^[0-9]+$/ ? $2 : "x") } END { print v }' "$conf" 2>/dev/null)" || count=x
        fi
        if [[ "$count" == x ]]; then state=unknown note="기억 횟수 확인 필요"; continue; fi
        [[ -z "$count" ]] || (( 10#$count >= 4 )) || continue
        if grep -Eiq "$option" <<< "$line"; then
            printf 'yes\tPAM 인자\n'
            return 0
        fi
        ciip_display_name display "$conf"
        if [[ -f "$conf" && -r "$conf" ]]; then
            if root_option_in_file "$conf"; then
                printf 'yes\t%s\n' "$display"
                return 0
            fi
        elif [[ "$explicit" == true || -e "$conf" || -L "$conf" || ( -d "${conf%/*}" && ! -x "${conf%/*}" ) ]]; then
            state=unknown note="$display 조회 실패"
            continue
        fi
        [[ "$state" == unknown ]] || state=no note=""
    done <<< "$lines"
    [[ -z "$state" ]] || printf '%s\t%s\n' "$state" "$note"
}

# root가 비밀번호를 바꿀 때에도 복잡성·기억 규칙을 강제하는지(enforce_for_root) 확인한다.
# 인자는 pwquality.conf, pwhistory.conf, PAM 파일 순서다. 이 함수를 쓰는 점검의 pam_rows, pam_rows_unclear, pwquality_file_list를 이용한다.
apply_root_password_policy() {
    local quality_conf="$1" history_conf="$2"
    shift 2
    local file lines policy state note missing="" partial=false unknown=false
    for file in "$@"; do
        [[ -f "$file" && -r "$file" ]] && lines="$(pam_rows "$file")" || continue
        for policy in 복잡성 "비밀번호 기억"; do
            if [[ "$policy" == 복잡성 ]]; then
                state="$(root_quality_state "$quality_conf" "$lines")"
            else
                state="$(root_history_state "$history_conf" "$lines")"
            fi
            [[ -n "$state" ]] || continue
            note="${state#*$'\t'}" state="${state%%$'\t'*}"
            if [[ "$state" == no ]] && pam_rows_unclear "$file"; then
                state=unknown note="적용되는 PAM 인자를 정할 수 없음"
            fi
            note="${note:+ ($note)}"
            command_result+=$'\n'"- enforce_for_root ${policy}(${file}): "
            case "$state" in
                yes) command_result+="설정됨${note}" ;;
                unknown) command_result+="확인 불가${note}"; unknown=true ;;
                *)
                    command_result+="설정 없음${note}"
                    # 가이드는 system-auth(Debian은 common-password)를 기준으로 하므로 password-auth에만 없으면 확인 대상으로 둔다.
                    if [[ "$file" == */password-auth ]]; then partial=true
                    elif [[ "$missing" != *"$policy"* ]]; then missing+="${missing:+, }$policy"; fi
                    ;;
            esac
        done
    done
    if [[ -n "$missing" ]]; then
        note="root가 비밀번호를 바꿀 때 규칙을 강제하는 enforce_for_root가 설정되어 있지 않습니다: ${missing}."
        if [[ "$diagnosis_result" == VULNERABLE ]]; then
            inspection_summary+=" $note"
        else
            inspection_summary="$note"
        fi
        diagnosis_result="VULNERABLE"
        status="취약"
    elif [[ "$diagnosis_result" == GOOD ]] && [[ "$partial" == true || "$unknown" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="다른 비밀번호 정책은 기준을 충족하지만 root에게도 강제하는 enforce_for_root 설정을 확인할 수 없습니다."
        [[ "$partial" == false ]] || inspection_summary="system-auth에는 enforce_for_root가 있지만 password-auth에는 없습니다. root의 비밀번호를 바꾸는 경로를 확인하세요."
    fi
}
