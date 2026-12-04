#!/bin/bash

audit_unix_bind_policy() {
    local mode="$1"
    local config="${CIIP_BIND_CONFIG:-}" candidate checker="" counts
    local matches=0 broad blocked review keys primary_review forwarded forwarding_blocked forwarding_review
    local format='^([0-9]+[[:space:]]){2}[0-9]+$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 DNS 서버의 BIND 설정 경로와 영역별 전송 제한을 확인하세요."
    command_executed="named-checkconf -c -p -x로 영역별 allow-transfer 적용 정책 조회"
    command_result=""
    if [[ "$mode" == update ]]; then
        format='^([0-9]+[[:space:]]){7}[0-9]+$'
        inspection_summary="실제 DNS 서비스의 동적 업데이트 범위와 키·주 서버 승인 정책을 대조하세요."
        command_executed="named-checkconf -c -p -x로 영역별 업데이트 및 전달 정책 조회"
    fi

    if [[ -z "$config" ]]; then
        for candidate in /etc/named.conf /etc/bind/named.conf; do
            [[ -e "$candidate" || -L "$candidate" ]] || continue
            matches=$((matches + 1))
            config="$candidate"
        done
        if (( matches != 1 )); then
            command_result="기본 BIND 설정 후보 ${matches}개. CIIP_BIND_CONFIG로 실제 설정 경로를 지정하세요."
            return 0
        fi
    elif [[ "$config" != /* ]]; then
        command_result="CIIP_BIND_CONFIG는 절대 경로로 지정해야 합니다."
        return 0
    fi
    if [[ ! -f "$config" || ! -r "$config" ]]; then
        command_result="지정된 BIND 설정 파일 조회 불가"
        return 0
    fi

    if ! checker=$(command -v named-checkconf); then
        for candidate in /usr/sbin/named-checkconf /usr/local/sbin/named-checkconf /opt/freeware/sbin/named-checkconf; do
            if [[ -f "$candidate" && -x "$candidate" ]]; then
                checker="$candidate"
                break
            fi
        done
    fi
    if [[ -z "$checker" ]]; then
        command_result="named-checkconf 조회 불가"
        return 0
    fi

    # Read canonical policy with plugin loading suppressed and shared keys masked.
    local query=("$checker" -c -p -x "$config")
    if command -v timeout >/dev/null 2>&1; then
        query=(timeout 10 "${query[@]}")
    elif command -v gtimeout >/dev/null 2>&1; then
        query=(gtimeout 10 "${query[@]}")
    fi
    if ! counts=$(set -o pipefail
        LC_ALL=C "${query[@]}" 2>/dev/null | LC_ALL=C awk -v mode="$mode" -f "${LIB_DIR}/bind_zone_policy.awk" 2>/dev/null
    ) || [[ ! "$counts" =~ $format ]]; then
        command_result="BIND 설정 파싱 또는 적용 정책 조회 불가"
        return 0
    fi

    if [[ "$mode" == update ]]; then
        read -r broad blocked keys primary_review forwarded forwarding_blocked forwarding_review review <<< "$counts"
        command_result="주 영역 전체 허용 ${broad}개, 전면 차단 ${blocked}개, 키 정책 ${keys}개, ACL 추가 확인 ${primary_review}개"
        command_result+=$'\n'"보조 영역 전달 허용 ${forwarded}개, 전달 차단 ${forwarding_blocked}개, 전달 ACL 추가 확인 ${forwarding_review}개, 기타 추가 확인 ${review}건"
        return 0
    fi

    read -r broad blocked review <<< "$counts"
    command_result="전체 허용 영역 ${broad}개, 전면 차단 영역 ${blocked}개, 추가 확인 ${review}건"
    if (( broad > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 설정에서 모든 클라이언트에 전송을 허용하는 영역이 있습니다."
    elif (( blocked > 0 && review == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 전송 대상 영역의 적용 정책이 전면 차단입니다."
    else
        inspection_summary="영역별 전송 조건과 승인된 보조 서버를 대조하세요."
    fi
}
