#!/bin/bash
# 대상 표식을 확인하고 분리한 자료만 읽는다. 표시 결과는 판정 입력으로 쓰지 않는다.
inventory_display() {
    local file="$1" code="$2" label="$3" details="" days="${4:-}"
    [[ -f "$file" && -r "$file" ]] || return 0
    [[ "$days" =~ ^[1-9][0-9]{0,5}$ ]] || days=""
    details=$(CIIP_ROW_CODE="$code" CIIP_ROW_LABEL="$label" CIIP_ROW_DAYS="$days" LC_ALL=C awk '
        BEGIN {
            code=ENVIRON["CIIP_ROW_CODE"]
            label=ENVIRON["CIIP_ROW_LABEL"]
            days=ENVIRON["CIIP_ROW_DAYS"]
            prefix="CIIP:" code ":" (code=="D04ADMIN" ? "GRANT" : "ACCOUNT") ":"
        }
        NR==1 { sub(/^\357\273\277/, "") }
        { sub(/^[[:blank:]]+/, ""); sub(/[[:space:]]+$/, "") }
        /^([[]ERR-|TB[RS]-[0-9]+)/ { bad=1; next }
        index($0,"CIIP:" code ":COUNT:")==1 && /:COUNT:(0|[1-9][0-9]*):END$/ {
            counts++
            split($0,fields,":")
            expected=fields[4]+0
            next
        }
        code=="D03" && /^CIIP:D03:CASE_SENSITIVE:[01]:END$/ { next }
        index($0,prefix)==1 && /:END$/ {
            value=substr($0,length(prefix)+1)
            sub(/:END$/, "", value)
            if (!length(value) || value ~ /[[:cntrl:]]/ || seen[value]++) { bad=1; next }
            if (code=="D04ADMIN" && value !~ /^[^|]+\|(BUILTIN|(SYSTEM|ROLE):[^|]+)$/) { bad=1; next }
            if (code=="D03") {
                if (split(value,p,":")!=3 || !length(p[1]) || !length(p[2]) || !length(p[3])) { bad=1; next }
                life=p[2]
                if (life ~ /^[0-9]+([.][0-9]+)?$/) life=life "일"
                value=p[1] ", 사용 기간 " life ", 검증 함수 " p[3]
            }
            rows[++names]=value
            next
        }
        $0=="CIIP:" code || index($0,"CIIP:" code ":")==1 { bad=1 }
        END {
            if (bad || counts!=1 || (names && names!=expected)) exit
            for (i=1; i<=names; i++) print "- " label ": " rows[i]
            if (code=="D03" && days!="") print "- 최대 사용 기간 기준: " days "일"
            if (expected && !names) print "- " label ": 이름은 제출 자료에 없음"
        }
    ' < "$file") || details="- $label: 상세 표시 확인 불가"
    if [[ -n "$details" ]]; then evidence+="${evidence:+$'\n'}$details"; fi
}

# 리스너 설정에서 접속 제한 항목만 표시한다. 다른 줄은 비밀번호가 있을 수 있어 읽은 값을 남기지 않는다.
# listener_rules_display 파일 "키 정규식"
listener_rules_display() {
    local file="$1" rows display
    ciip_display_name display "$file"
    if [[ ! -e "$file" && ! -L "$file" ]]; then
        evidence+="${evidence:+$'\n'}- 설정 파일: 확인 불가 (파일이 없거나 접근할 수 없음: $display)"
        return 0
    fi
    if [[ ! -f "$file" || ! -r "$file" ]] ||
       ! rows=$(command_exec CIIP_KEYS="$2" LC_ALL=C awk '
            BEGIN { keys="^(" ENVIRON["CIIP_KEYS"] ")[[:space:]]*=" }
            NR==1 { sub(/^\357\273\277/, "") }
            { sub(/#.*/, ""); sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
            toupper($0) ~ keys { print "- " $0; if (toupper($0) !~ /^NET_CONN/) found++ }
            toupper($0) ~ /^INCLUDE/ { print "- 다른 설정 파일 포함: 내용 미확인"; found++ }
            END { if (!found) print "- 접속 제한 규칙: 설정 없음" }
        ' "$file" 2>/dev/null); then
        evidence+="${evidence:+$'\n'}- 설정 파일: 읽기 불가 ($display)"
        return 0
    fi
    evidence+="${evidence:+$'\n'}- 설정 파일: $display"$'\n'"$rows"
}

# 설정 파일 전체를 원본 출력에 남긴다.
listener_config_raw() {
    if [[ -f "$1" && ! -L "$1" && -r "$1" ]]; then
        local recorded=0 shown
        if [[ -n "${CIIP_COMMAND_LOG:-}" ]] && ciip_reference_begin; then
            # The interview repeats the check, so show the file only once.
            command_quote "$1" shown
            if grep -Fxq -- "cat -- $shown" "$CIIP_COMMAND_LOG" ||
               command_exec cat -- "$1" >/dev/null 2>&1; then recorded=1; fi
            ciip_reference_end
        fi
        if (( recorded && ! CIIP_REFERENCE_LOST )); then
            evidence+=$'\n- 설정 파일 전체: 원본 출력에 표시'
        else
            evidence+=$'\n- 설정 파일 전체: 확인 불가 (참고 기록 실패)'
        fi
    fi
}
