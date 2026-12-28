#!/bin/bash
# Count supported crypt(5) encodings without emitting shadow values.
# results.sh가 없으면 기록하지 않는다.
declare -F command_ran >/dev/null || command_ran() { :; }

audit_linux_password_algorithms() {
    local pam_file="$1"
    local counts
    diagnosis_result="MANUAL"
    inspection_summary="로컬 계정의 비밀번호 해시 알고리즘을 확인할 수 없습니다."
    command_executed="/etc/shadow 해시 알고리즘 분류 및 /etc/login.defs, $pam_file 확인"
    local encrypt_method pam_method
    encrypt_method="$(command_ran "awk (ENCRYPT_METHOD) /etc/login.defs"; awk '$1 == "ENCRYPT_METHOD" && $2 ~ /^[[:alnum:]_-]+$/ { method=$2 } END { print method }' /etc/login.defs 2>/dev/null || true)"

    pam_method="$(command_ran "awk (pam_unix 알고리즘) $pam_file"; awk '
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

    command_result="ENCRYPT_METHOD=${encrypt_method:-미확인}, $pam_file pam_unix=${pam_method:-미확인}, /etc/shadow 집계 미확인"
    if counts="$(command_ran "awk -F: (해시 알고리즘 건수 집계) /etc/shadow"; LC_ALL=C awk -F: '
        function valid_digest(text, size) { return length(text) == size && text ~ /^[a-zA-Z0-9.\/]+$/ }
        function valid_salt(text, size) { return length(text) > 0 && length(text) <= size && text !~ /[[:cntrl:]]/ }
        function valid_rounds(option,    n) {
            n = substr(option, 8)
            return option ~ /^rounds=[1-9][0-9]*$/ && length(n) <= 9 && n+0 >= 1000
        }
        NF != 9 || $1 == "" { unknown++; next }
        $2 == "" || $2 ~ /^[!*]/ { next }
        {
            fields = split($2, part, /[$]/)
            method = part[2]
            digest = part[fields]
            if (fields == 1 && valid_digest(digest, 13)) { weak++; next }
            if (part[1] != "") { unknown++; next }
            if (method == "1" && fields == 4 && valid_salt(part[3], 8) && valid_digest(digest, 22)) {
                weak++; next
            }
            if (method == "y" && fields == 5 && part[3] ~ /^[a-zA-Z0-9.\/]+$/ &&
                part[4] !~ /[^a-zA-Z0-9.\/]/ && length(part[4]) <= 86 && valid_digest(digest, 43)) {
                approved++; next
            }
            if ((method == "5" || method == "6") && (fields == 4 || (fields == 5 && valid_rounds(part[3]))) &&
                valid_salt(part[fields-1], 16) && valid_digest(digest, method == "5" ? 43 : 86)) {
                approved++; next
            }
        }
        { unknown++ }
        END { printf "%d:%d:%d", approved, weak, unknown }
    ' /etc/shadow 2>/dev/null)" && [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local approved="${BASH_REMATCH[1]}" weak="${BASH_REMATCH[2]}" unknown="${BASH_REMATCH[3]}"
        command_result="ENCRYPT_METHOD=${encrypt_method:-미확인}, $pam_file pam_unix=${pam_method:-미확인}, 안전한 해시 ${approved}건, 취약한 해시 ${weak}건, 형식 추가 확인 ${unknown}건"
        if (( weak )); then
            status="취약"
            diagnosis_result="VULNERABLE"
            inspection_summary="취약한 해시 알고리즘을 사용하는 활성 로컬 비밀번호가 있습니다."
        elif (( approved > 0 && unknown == 0 )) &&
             [[ "$encrypt_method" =~ ^(SHA256|SHA512|YESCRYPT)$ && "$pam_method" =~ ^(sha256|sha512|yescrypt)$ ]]; then
            status="양호"
            diagnosis_result="GOOD"
            inspection_summary="확인된 로컬 비밀번호 해시와 기본 알고리즘 및 PAM이 안전한 설정을 사용합니다."
        fi
    fi
    if [[ "$diagnosis_result" != VULNERABLE && "$pam_method" =~ ^(md5|bigcrypt|des)$ ]]; then
        status="취약"
        diagnosis_result="VULNERABLE"
        inspection_summary="PAM pam_unix 비밀번호 변경 설정에 취약한 해시 알고리즘이 지정되어 있습니다."
    fi
}
