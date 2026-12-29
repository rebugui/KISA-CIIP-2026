#!/bin/bash
# U-47: 기본 설정을 쓰는 Postfix 하나가 실행 중일 때 호출한다.
# 모든 주소를 신뢰하고 거부 규칙보다 먼저 허용하는 설정만 취약으로 정한다.

judge_postfix_relay() {
    local networks relay recipient overrides line token found=false permits=0
    networks=$(command_exec postconf -h mynetworks 2>/dev/null) &&
        relay=$(command_exec postconf -h smtpd_relay_restrictions 2>/dev/null) &&
        recipient=$(command_exec postconf -h smtpd_recipient_restrictions 2>/dev/null) &&
        overrides=$(command_postconf_overrides relay 2>/dev/null) || return 0
    command_result+=$'\n'"- Postfix mynetworks: $networks"
    command_result+=$'\n'"- smtpd_relay_restrictions: ${relay:-빈 값}"$'\n'"- smtpd_recipient_restrictions: ${recipient:-빈 값}"
    if [[ -n "$overrides" ]]; then
        command_result+=$'\n- master.cf: 서비스별 릴레이 설정 확인 필요'
        return 0
    fi
    # 앞 단계의 접속 제한이나 루프백 수신은 외부 릴레이를 막을 수 있다.
    local -a tokens
    overrides=$(command_exec postconf -P 2>/dev/null) || return 0
    while IFS= read -r line; do
        [[ "$line" =~ ^[^[:space:]/=]+/[^[:space:]/=]+/(smtpd_(client|helo|sender)_restrictions|inet_interfaces)[[:space:]]*= ]] || continue
        command_result+=$'\n'"- master.cf: $line (릴레이 제한에 미치는 영향 확인 필요)"
        return 0
    done <<< "$overrides"
    for token in smtpd_client_restrictions smtpd_helo_restrictions smtpd_sender_restrictions; do
        line=$(command_exec postconf -h "$token" 2>/dev/null) || return 0
        [[ -z "$line" ]] && continue
        command_result+=$'\n'"- $token: $line (릴레이 제한에 미치는 영향 확인 필요)"
        return 0
    done
    line=$(command_exec postconf -h inet_interfaces 2>/dev/null) || return 0
    read -r -a tokens <<< "${line//,/ }"
    for token in ${tokens[@]+"${tokens[@]}"}; do
        case "$token" in
            loopback-only|localhost|127.*|'[::1]'|::1) ;;
            *) found=true ;;
        esac
    done
    if [[ "$found" == false ]]; then
        command_result+=$'\n'"- inet_interfaces: ${line:-빈 값} (외부에서 접속할 수 없는 주소)"
        return 0
    fi
    found=false
    read -r -a tokens <<< "${networks//,/ }"
    for token in "${tokens[@]}"; do
        case "$token" in
            0.0.0.0/0|::/0|'[::]/0') found=true ;;
            *[!0-9a-fA-F.:/\[\]]*) return 0 ;;
        esac
    done
    [[ "$found" == true && "$networks$relay$recipient" != *$'\n'* ]] || return 0
    for line in "$relay" "$recipient"; do
        [[ -n "$line" ]] || continue
        read -r -a tokens <<< "${line//,/ }"
        found=false
        for token in "${tokens[@]}"; do
            case "$token" in
                permit_mynetworks) found=true; break ;;
                permit_sasl_authenticated) ;;
                *) return 0 ;;
            esac
        done
        [[ "$found" == true ]] || return 0
        permits=$((permits+1))
    done
    if (( permits )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="Postfix 릴레이 정책에서 전체 주소 대역이 거부 조건보다 먼저 허용됩니다."
    fi
}
