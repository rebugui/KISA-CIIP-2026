#!/bin/bash
# Classify local password storage without emitting hash values.

audit_linux_password_algorithms() {
    local pam_file="$1"
    local counts
    diagnosis_result="MANUAL"
    inspection_summary="로컬 계정의 비밀번호 해시 알고리즘을 확인할 수 없습니다."
    command_executed="/etc/shadow 해시 알고리즘 분류 및 /etc/login.defs, $pam_file 확인"
    local encrypt_method pam_method
    encrypt_method="$(awk '$1 == "ENCRYPT_METHOD" && $2 ~ /^[[:alnum:]_-]+$/ { method=$2 } END { print method }' /etc/login.defs 2>/dev/null || true)"

    pam_method="$(awk '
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

    if counts="$(awk -F: '
        NF != 9 || $1 == "" { unknown++; next }
        $2 == "" || $2 ~ /^[!*]/ { next }
        $2 ~ /^[$](5|6|y)[$]/ { approved++; next }
        $2 ~ /^[$]1[$]/ || ($2 ~ /^[./0-9A-Za-z]+$/ && length($2) == 13) { weak++; next }
        { unknown++ }
        END { printf "%d:%d:%d", approved, weak, unknown }
    ' /etc/shadow 2>/dev/null)" && [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local approved="${BASH_REMATCH[1]}" weak="${BASH_REMATCH[2]}" unknown="${BASH_REMATCH[3]}"
        command_result="ENCRYPT_METHOD=${encrypt_method:-미확인}, $pam_file pam_unix=${pam_method:-미확인}, 안전한 해시 ${approved}건, 취약한 해시 ${weak}건, 형식 추가 확인 ${unknown}건"
        if (( weak )); then
            status="취약"
            diagnosis_result="VULNERABLE"
            inspection_summary="취약한 해시 알고리즘을 사용하는 활성 로컬 비밀번호가 있습니다."
        elif [[ "$pam_method" =~ ^(md5|bigcrypt|des)$ ]]; then
            status="취약"
            diagnosis_result="VULNERABLE"
            inspection_summary="PAM pam_unix 비밀번호 변경 설정에 취약한 해시 알고리즘이 지정되어 있습니다."
        elif (( approved > 0 && unknown == 0 )) &&
             [[ "$encrypt_method" =~ ^(SHA256|SHA512|YESCRYPT)$ && "$pam_method" =~ ^(sha256|sha512|yescrypt)$ ]]; then
            status="양호"
            diagnosis_result="GOOD"
            inspection_summary="확인된 로컬 비밀번호 해시와 기본 알고리즘 및 PAM이 안전한 설정을 사용합니다."
        fi
    fi

}
