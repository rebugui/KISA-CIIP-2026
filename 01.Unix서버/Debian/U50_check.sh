#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-50
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : DNS ZoneTransfer 설정
# @Description : allow-transfer 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1

ITEM_ID="U-50"
ITEM_NAME="DNS ZoneTransfer 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="DNSZoneTransfer 설정을 통해 비인가자에 대한 무단 접근을 방지하기 위함"
GUIDELINE_THREAT="ZoneTransfer를 모든 사용자에게 허용할 경우, 비인가자에게 호스트 정보, 시스템 정보 등 중요 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ZoneTransfer를 허가된 사용자에게만 허용한 경우"
GUIDELINE_CRITERIA_BAD="Zone Transfer를 모든 사용자에게 허용한 경우"
GUIDELINE_REMEDIATION="DNS 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 DNS 서비스 사용 시 DNSZoneTransfer를 허가된 사용자에게만 전송 허용하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 DNS 서버의 BIND 설정 경로를 확인하세요."
    local command_result=""
    local file counts broad blocked review
    local named_config="" named_transfer_default="" named_version=""
    local -a candidates=()
    local named_state="" proc_file proc_name argument previous named_path other_dns=""
    local named_observed=0 proc_scope_available=false
    [[ ! -r /proc/self/comm && ! -r /proc/1/comm ]] || proc_scope_available=true
    command_processes
    for proc_file in /proc/[0-9]*/comm; do
        { read -r proc_name <"$proc_file"; } 2>/dev/null || continue
        case "$proc_name" in
            named|named-pkcs11|named-sdb) named_observed=$((named_observed + 1)) ;;
            named-checkconf|named-checkzone|named-compilezo*|named-rrchecker|named-journalpr*) ;;
            named[-_]*|named[0-9]*|pdns_server|pdns_server-*|pdns_recursor|nsd|"nsd: "*|knotd|unbound|dnsmasq|coredns)
                [[ " $other_dns " == *" $proc_name "* ]] || other_dns+="${other_dns:+ }$proc_name" ;;
        esac
    done
    if [[ -z "${CIIP_BIND_CONFIG:-}" ]]; then
        # 실행 중인 named의 -c 경로. stopped, default(-c 없음), unknown 또는 경로.
        if [[ -r /proc/self/comm || -r /proc/1/comm ]]; then
            # 다른 사용자 프로세스가 숨겨질 수 있으므로 미실행 확인은 root에서만 인정한다.
            if (( EUID == 0 )); then named_state=stopped; else named_state=unseen; fi
            command_processes
            for proc_file in /proc/[0-9]*/comm; do
                { read -r proc_name <"$proc_file"; } 2>/dev/null || continue
                [[ "$proc_name" == named || "$proc_name" == named-pkcs11 || "$proc_name" == named-sdb ]] || continue
                named_path=default previous=""
                if [[ ! -r "${proc_file%comm}cmdline" ]]; then
                    named_path=unknown
                else
                    command_read -0 "${proc_file%comm}cmdline"
                    while IFS= read -r -d '' argument; do
                        if [[ "$previous" == -c ]]; then named_path="$argument"
                        elif [[ "$argument" == -t* ]]; then named_path=unknown; break
                        elif [[ "$argument" == -c?* ]]; then named_path="${argument#-c}"
                        fi
                        previous="$argument"
                    done <"${proc_file%comm}cmdline"
                fi
                [[ "$named_path" == default || "$named_path" == /* ]] || named_path=unknown
                if [[ "$named_state" != stopped && "$named_state" != unseen && "$named_state" != "$named_path" ]]; then named_path=unknown; fi
                named_state="$named_path"
            done
        else
            named_state=unknown
        fi
    fi
    if [[ -n "${CIIP_BIND_CONFIG:-}" ]]; then
        if [[ "$CIIP_BIND_CONFIG" == /* && -f "$CIIP_BIND_CONFIG" ]]; then
            candidates+=("$CIIP_BIND_CONFIG")
        fi
    elif [[ "$named_state" == /* ]]; then
        [[ ! -f "$named_state" ]] || candidates+=("$named_state")
    elif [[ "$named_state" != unknown ]]; then
        for file in /etc/bind/named.conf /etc/named.conf; do
            [[ ! -f "$file" ]] || candidates+=("$file")
        done
    fi
    command_result="- 영역별 allow-transfer 정책: 확인하지 않음 (named-checkconf 결과 없음 또는 점검 조건 미충족)"
    if [[ "$proc_scope_available" == true ]] &&
        { [[ -z "$other_dns" ]] || (( named_observed > 0 )); } &&
        (( ${#candidates[@]} == 1 )) &&
        # 실행 중인 named의 설정일 때만 그 버전의 기본값을 적용한다.
        { linux_named_config /etc/bind/named.conf
          [[ -n "$other_dns" || -z "$named_config" || ! "$named_config" -ef "${candidates[0]}" ]] || linux_named_transfer_default; } &&
        counts="$(command_exec named-checkconf -p -x "${candidates[0]}" 2>/dev/null |
            awk -v fallback="$named_transfer_default" -v version="$named_version" '# Read canonical named-checkconf output. Treat complex ACLs as needing review.
function effective_policy(zone, policy_name,    result) {
    result = policy["zone:" zone, policy_name]
    if (!result && inherited[zone]) result = policy[inherited[zone], policy_name]
    if (!result) result = policy["global", policy_name]
    return result
}
/^[[:space:]]*};[[:space:]]*$/ {
    if (depth == acl_depth && acl_depth > 0) {
        if (qualified) policy[acl_owner, acl_kind] = "review"
        else policy[acl_owner, acl_kind] = acl == "any;" ? "any" : acl == "none;" ? "none" : "review"
        transfer[acl_owner] = acl_text " };"
        acl_depth = 0
    }
    delete scope[depth]
    delete block[depth]
    if (depth == 0) invalid = 1
    else depth--
    next
}
acl_depth > 0 {
    sub(/^[[:space:]]+/, "")
    acl_text = acl_text " " $0
    token = $0
    gsub(/[[:space:]"]/, "", token)
    acl = acl token
    if ($0 ~ /[{][[:space:]]*$/) depth++
    next
}
# "} keys {" 같은 행은 닫고 다시 열어 깊이가 같다.
/^[[:space:]]*}.*[{][[:space:]]*$/ { next }
$1 == "plugin" { review++; special=1 }
# rndc addzone으로 더한 영역은 이 출력에 나오지 않으므로 전면 차단이라고 볼 수 없다.
$1 == "allow-new-zones" && $2 == "yes;" { review++; rows = rows "\nallow-new-zones yes: 실행 중 추가한 영역은 rndc로 확인 필요" }
scope[depth] == "view" && ($1 ~ /^(match-clients|match-destinations)$/ ||
    ($1 == "match-recursive-only" && $2 == "yes;")) { restricted_view[block[depth]] = 1 }
/[{][[:space:]]*$/ {
    parent = block[depth]
    kind = scope[depth]
    depth++
    if ($1 == "catalog-zones" || $1 == "dlz" || $1 == "dyndb") { review++; special=1 }
    if (depth == 1 && $1 == "options") {
        scope[depth] = "options"
        block[depth] = "global"
    } else if (depth == 1 && $1 == "view") {
        scope[depth] = "view"
        block[depth] = "view:" ++views
        view_name[block[depth]] = $2
        if (views > 1) restricted_view[block[depth]] = 1
    } else if ((depth == 1 || kind == "view") && $1 == "zone") {
        scope[depth] = "zone"
        block[depth] = "zone:" ++zones
        inherited[zones] = parent
        zone_name[zones] = $2
    } else if (mode == "update" && kind == "zone" && $1 == "update-policy") {
        key_policy[parent] = 1
    } else if ((kind == "options" || kind == "view" || kind == "zone") &&
               ((mode == "update" && $1 ~ /^(allow-update|allow-update-forwarding)$/) ||
                (mode != "update" && $1 == "allow-transfer"))) {
        acl_depth = depth
        qualified = (NF != 2 || $2 != "{")
        acl_owner = parent
        acl_kind = $1
        acl = ""
        acl_text = $0
        sub(/^[[:space:]]+/, "", acl_text)
    }
    next
}
scope[depth] == "zone" && mode == "update" && $1 == "update-policy" { key_policy[block[depth]] = 1 }
# 배포판이 넣는 루프백·빈 영역은 기본값만으로 취약으로 보지 않는다.
scope[depth] == "zone" && $1 == "file" && $2 ~ /\/?(db|named)[.]empty";$/ { packaged[block[depth]] = 1 }
scope[depth] == "zone" && $1 == "type" {
    zone_type[block[depth]] = $2
}
END {
    if (depth || invalid || acl_depth) exit 1
    for (i=1; i<=zones; i++) {
        id = "zone:" i
        type = zone_type[id]
        if (type ~ /^(forward|stub|static-stub|hint|redirect);$/) continue
        owner = id
        if (!(owner in transfer)) owner = inherited[i]
        if (!(owner in transfer)) owner = "global"
        value = (owner in transfer) ? transfer[owner] : "allow-transfer 명시 없음"
        implied = ""
        if (!(owner in transfer) && fallback != "" && !special && inherited[i] == "") {
            value = value " (BIND " version " 기본값 " fallback ")"
            if (fallback == "none" || !((id in packaged) || tolower(zone_name[i]) ~ /^"([.]|localhost|localhost[.]localdomain|(0|127|255|1[.]0[.]0[.]127)[.]in-addr[.]arpa|(1|0)([.]0)+[.]ip6[.]arpa)[.]?"$/)) implied = fallback
        }
        prefix = view_name[inherited[i]] == "" ? "" : "view " view_name[inherited[i]] " "
        rows = rows "\n" prefix "zone " zone_name[i] " " value
        if (type !~ /^(primary|master|secondary|slave);$/) {
            review++
            continue
        }
        if (mode == "update") {
            if (type ~ /^(secondary|slave);$/) {
                effective = effective_policy(i, "allow-update-forwarding")
                if (!effective || effective == "none") forwarding_blocked++
                else if (effective == "any") forwarding_allowed++
                else forwarding_review++
            } else if (key_policy[id]) keys++
            else {
                effective = effective_policy(i, "allow-update")
                if (effective == "any" && !restricted_view[inherited[i]]) broad++
                else if (!effective || effective == "none") blocked++
                else primary_review++
            }
            continue
        }
        effective = effective_policy(i, "allow-transfer")
        if (!effective) effective = implied
        if (effective == "any" && !restricted_view[inherited[i]]) broad++
        else if (effective == "none") blocked++
        else review++
    }
    if (mode == "update")
        print broad+0, blocked+0, keys+0, primary_review+0, forwarding_allowed+0, forwarding_blocked+0, forwarding_review+0, review+0
    else print broad+0, blocked+0, (review+0) rows
}' 2>/dev/null)"; then
        read -r broad blocked review <<< "$counts"
        command_result="- 전송을 모두 허용하는 영역: ${broad}개"$'\n'"- 전송을 전면 차단한 영역: ${blocked}개"$'\n'"- 추가 확인이 필요한 영역: ${review}개"
        [[ -z "$named_transfer_default" ]] || command_result+=$'\n'"- allow-transfer를 적지 않은 영역의 기본값: ${named_transfer_default} (실행 중인 BIND ${named_version})"
        if (( broad )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="영역의 적용 설정에 모든 클라이언트로 전송을 허용하는 정책이 있습니다."
        elif (( blocked && ! review )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 전송 대상 영역의 적용 정책이 전면 차단으로 설정되어 있습니다."
        else
            inspection_summary="영역별 전송 제한과 승인된 보조 서버를 대조하세요."
        fi
    fi

    command_result+=$'\n'"- 실행 중인 named: ${named_observed}개"
    if (( ${#candidates[@]} )); then
        command_result+=$'\n'"- BIND 설정 파일: ${candidates[*]}"
    else
        command_result+=$'\n'"- BIND 설정 파일: 점검할 파일을 찾지 못함"
    fi
    if [[ "$named_state" == unknown ]]; then
        inspection_summary="실행 중인 named의 설정 경로를 확정할 수 없습니다. CIIP_BIND_CONFIG로 지정하세요."
    elif [[ "$named_state" == unseen ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="현재 계정에서 named 실행 여부와 실제 적용 설정 범위를 확인할 수 없습니다(root 권한 또는 명시한 CIIP_BIND_CONFIG 필요)."
    elif [[ "$named_state" == stopped ]]; then
        local service_state service_evidence
        read_linux_service_state dns
        command_result+=$'\n'"$service_evidence"
        if [[ "$service_state" == stopped ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="실행 중인 DNS(named) 서비스가 확인되지 않습니다(남은 설정이 있으면 참고)."
        else
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="DNS 서비스 중지를 확인하지 못했습니다. 실행 중인 서비스와 실제 영역 전송 정책을 확인하세요."
        fi
    fi
    if [[ "$proc_scope_available" != true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="프로세스 조회 범위를 확보하지 못했습니다. 실행 중인 DNS 종류와 실제 설정 경로를 확인하세요."
        command_result+=$'\n'"- 프로세스 목록: 확인 불가 (/proc 조회 실패)"
    fi
    if [[ -n "$other_dns" ]]; then
        command_result+=$'\n'"- 다른 DNS 또는 미확인 named 변형 프로세스: ${other_dns}"
        local other_note="다른 DNS 또는 미확인 named 변형(${other_dns})을 관찰했습니다. 해당 프로세스의 DNS 역할과 실제 Zone Transfer 정책을 확인하세요."
        if [[ "$diagnosis_result" == GOOD ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="$other_note"
        elif [[ "$diagnosis_result" == MANUAL ]]; then
            inspection_summary+=" $other_note"
        fi
    fi

    if [[ ( "$diagnosis_result" == MANUAL || ( "$diagnosis_result" == VULNERABLE && -n "$named_transfer_default" ) ) && "${counts:-}" == *$'\n'* ]]; then
        local row display
        command_result+=$'\n- 영역별 전송 설정'
        while IFS= read -r row; do
            ciip_display_name display "$row"
            command_result+=$'\n'"  - $display"
        done <<< "${counts#*$'\n'}"
    fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
