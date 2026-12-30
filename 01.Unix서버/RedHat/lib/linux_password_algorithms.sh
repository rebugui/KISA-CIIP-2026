#!/bin/bash
# Count supported crypt(5) encodings without emitting shadow values.
# results.sh가 없으면 기록하지 않는다.
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

# SHA-2 계열과 yescrypt 형식을 확인하는 함수. /etc/shadow와 /etc/passwd 점검에서 같이 쓴다.
linux_safe_hash_awk='
    function valid_digest(text, size) { return length(text) == size && text ~ /^[a-zA-Z0-9.\/]+$/ }
    function valid_salt(text, size) { return length(text) > 0 && length(text) <= size && text !~ /[[:cntrl:]]/ }
    function valid_rounds(option,    n) {
        n = substr(option, 8)
        return option ~ /^rounds=[1-9][0-9]*$/ && length(n) <= 9 && n+0 >= 1000
    }
    function safe_hash(text,    part, fields, method) {
        fields = split(text, part, /[$]/); method = part[2]
        if (part[1] != "") return 0
        if (method == "y") return fields == 5 && part[3] ~ /^[a-zA-Z0-9.\/]+$/ &&
            part[4] !~ /[^a-zA-Z0-9.\/]/ && length(part[4]) <= 86 && valid_digest(part[5], 43)
        return (method == "5" || method == "6") && (fields == 4 || (fields == 5 && valid_rounds(part[3]))) &&
            valid_salt(part[fields-1], 16) && valid_digest(part[fields], method == "5" ? 43 : 86)
    }
'

audit_linux_password_algorithms() {
    local pam_file="$1"
    local counts
    diagnosis_result="MANUAL"
    inspection_summary="로컬 계정의 비밀번호 해시 알고리즘을 확인할 수 없습니다."

    local encrypt_method pam_method
    encrypt_method="$(command_exec awk '$1 == "ENCRYPT_METHOD" && $2 ~ /^[[:alnum:]_-]+$/ { method=$2 } END { print method }' /etc/login.defs 2>/dev/null || true)"

    pam_method="$(command_exec awk '
        { sub(/#.*/, "") }
        $1 == "password" || $1 == "-password" {
            for (i=2; i<=NF; i++) {
                if ($i !~ /(^|\/)pam_unix[.]so$/) continue
                modules++
                for (j=i+1; j<=NF; j++) {
                    if ($j ~ /^(sha256|sha512|yescrypt|md5|bigcrypt|blowfish|des)$/) {
                        method=$j; options++
                    }
                }
            }
        }
        END { if (modules == 1 && options == 1) print method }
    ' "$pam_file" 2>/dev/null || true)"

    local settings="- /etc/login.defs ENCRYPT_METHOD: ${encrypt_method:-확인 불가}"$'\n'"- $pam_file pam_unix 알고리즘: ${pam_method:-확인 불가}"
    command_result="$settings"$'\n'"- /etc/shadow 해시 집계: 확인 불가"
    if counts="$(command_exec LC_ALL=C awk -F: "$linux_safe_hash_awk"'
        NF != 9 || $1 == "" { review[++unknown]="이름 확인 불가 (행 " NR ")"; next }
        { rows++ }
        $2 == "" { next }
        $2 ~ /^[!*]/ {
            # 잠금 표시 뒤에 남은 해시는 잠금을 풀면 다시 쓰인다. 해시 형식이 아닌 문자는 잠금 표시로 본다.
            rest = $2; sub(/^[!*]+/, "", rest)
            if (rest ~ /^[$_]/ || (length(rest) >= 13 && rest ~ /^[.\/0-9A-Za-z]+$/)) {
                if (!safe_hash(rest)) locked[++left]=$1
            }
            next
        }
        safe_hash($2) { approved++; next }
        {
            fields = split($2, part, /[$]/)
            method = part[2]
            digest = part[fields]
            if (fields == 1 && valid_digest(digest, 13)) { names[++weak]=$1; next }
            if (part[1] != "") { review[++unknown]=$1; next }
            if (method == "1" && fields == 4 && valid_salt(part[3], 8) && valid_digest(digest, 22)) {
                names[++weak]=$1; next
            }
        }
        { review[++unknown]=$1 }
        END {
            printf "%d:%d:%d:%d:%d", approved, weak, unknown, rows, left
            for (i=1; i<=weak; i++) printf "\nweak:%s", names[i]
            for (i=1; i<=unknown; i++) printf "\nreview:%s", review[i]
            for (i=1; i<=left; i++) printf "\nlocked:%s", locked[i]
        }
    ' /etc/shadow 2>/dev/null)" && [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local approved="${BASH_REMATCH[1]}" weak="${BASH_REMATCH[2]}" unknown="${BASH_REMATCH[3]}" rows="${BASH_REMATCH[4]}" left="${BASH_REMATCH[5]}"
        local kind account display weak_list="" review_list="" locked_list=""
        if (( weak || unknown || left )); then
            while IFS=: read -r kind account; do
                if declare -F ciip_display_name >/dev/null; then
                    ciip_display_name display "$account"
                else
                    printf -v display '%q' "$account"
                fi
                case "$kind" in
                    weak) weak_list+=$'\n'"  - $display" ;;
                    review) review_list+=$'\n'"  - $display" ;;
                    locked) locked_list+=$'\n'"  - $display" ;;
                esac
            done <<< "${counts#*$'\n'}"
        fi
        command_result="$settings"$'\n'"- 안전한 해시: ${approved}건"$'\n'"- 취약한 해시: ${weak}건$weak_list"$'\n'"- 형식 추가 확인: ${unknown}건$review_list"
        (( approved || ! left )) || command_result+=$'\n'"- 잠긴 계정에 남은 확인 필요 값: ${left}건$locked_list"
        if (( weak )); then
            status="취약"
            diagnosis_result="VULNERABLE"
            inspection_summary="취약한 해시 알고리즘을 사용하는 활성 로컬 비밀번호가 있습니다."
        elif (( rows > 0 && unknown == 0 )); then
            if [[ "$encrypt_method" =~ ^(SHA256|SHA512|YESCRYPT)$ && "$pam_method" =~ ^(sha256|sha512|yescrypt)$ ]]; then
                if (( approved == 0 )) && command_exec awk '/^[+-]/ { found=1 } END { exit !found }' /etc/shadow /etc/passwd 2>/dev/null; then
                    inspection_summary="/etc/shadow에 사용 가능한 비밀번호가 설정된 로컬 계정은 없지만, 외부 계정(NIS)을 읽는 행이 있습니다. 외부 계정의 해시 알고리즘을 확인하세요."
                    command_result+=$'\n'"- 외부 계정을 읽는 행(+ 또는 -): 있음"
                elif (( approved == 0 && left > 0 )); then
                    inspection_summary="사용 가능한 비밀번호가 설정된 계정은 없지만, 잠긴 계정에 안전한 해시인지 확인되지 않은 값이 남아 있습니다. 해당 계정을 확인하세요."
                else
                    status="양호"
                    diagnosis_result="GOOD"
                    inspection_summary="확인된 로컬 비밀번호 해시와 기본 알고리즘 및 PAM이 안전한 설정을 사용합니다."
                    (( approved )) || inspection_summary="/etc/shadow에 사용 가능한 비밀번호가 설정된 계정이 없고, 기본 알고리즘과 PAM이 안전한 설정을 사용합니다."
                fi
            else
                inspection_summary="저장된 해시에서는 취약한 알고리즘을 찾지 못했습니다. ENCRYPT_METHOD와 PAM의 알고리즘 설정을 확인하세요."
            fi
        fi
    fi
    if [[ "$diagnosis_result" != VULNERABLE && "$pam_method" =~ ^(md5|bigcrypt|des)$ ]]; then
        status="취약"
        diagnosis_result="VULNERABLE"
        inspection_summary="PAM pam_unix 비밀번호 변경 설정에 취약한 해시 알고리즘이 지정되어 있습니다."
    fi
}
