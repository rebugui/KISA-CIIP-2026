#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | Altibase | D-10 | 원격에서 DB 서버로의 접속 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/altibase.sh" || exit 1


inspect_listener_policy() (
    local scope="$1" input bytes dest
    shift
    umask 077
    local scratch
    scratch=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$scratch")" EXIT
    local -a copies=()
    for input in "$@"; do
        [[ -f "$input" && ! -L "$input" && -r "$input" ]] || { echo "MANUAL 0"; return; }
        dest="$scratch/input-${#copies[@]}"
        # Never follow a copied symlink. Cap the temporary file even if the source grows.
        dbms_submission "$input"
        bytes=$(command_exec stat -c %s -- "$input" 2>/dev/null ||
                command_exec stat -f %z "$input" 2>/dev/null) || return 1
        [[ "$bytes" =~ ^[0-9]+$ ]] || return 1
        if (( bytes > 8388608 )); then echo "MANUAL 0"; return; fi
        (ulimit -f 16384; command_exec cp -P -- "$input" "$dest") 2>/dev/null || { echo "MANUAL 0"; return; }
        [[ -f "$dest" && ! -L "$dest" ]] || { echo "MANUAL 0"; return; }
        bytes=$(wc -c < "$dest") || return 1
        if (( bytes > 8388608 )); then echo "MANUAL 0"; return; fi
        LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$dest" 2>/dev/null | wc -c >/dev/null || { echo "MANUAL 0"; return; }
        if (( ${#copies[@]} == 0 )); then
            command_exec LC_ALL=C grep -Ei $'^(\357\273\277)?[[:space:]]*(ACCESS_LIST|NET_CONN_IP_STACK|LSNR_INVITED_IP|LSNR_DENIED_IP|INCLUDE)' \
                -- "$dest" >/dev/null 2>&1 || :
        else
            command_read "$dest"
        fi
        copies+=("$dest")
    done
    command_exec CIIP_SCOPE="$scope" LC_ALL=C awk '
        BEGIN { scope = ENVIRON["CIIP_SCOPE"]; order = ENVIRON["CIIP_ALTIBASE_ACCESS_RULE_ORDER"] }
        function trim(s) {
            sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s)
            return s
        }
        function bits(n, width,    result, i) {
            for (i = 0; i < width; i++) {
                result = (n % 2) result
                n = int(n / 2)
            }
            return result
        }
        function ipv4(addr,    fields,n,i,out) {
            n = split(addr, fields, /\./)
            if (n != 4) return ""
            for (i = 1; i <= n; i++) {
                if (fields[i] !~ /^(0|[1-9][0-9]*)$/ || length(fields[i]) > 3 || fields[i]+0 > 255) return ""
                out = out bits(fields[i]+0, 8)
            }
            return out
        }
        function hextets(s,    words,n,i,j,d,out) {
            if (s == "") return ""
            n = split(s, words, ":")
            for (i = 1; i <= n; i++) {
                if (length(words[i]) > 4 || words[i] !~ /^[0-9a-fA-F]+$/) return "!"
                for (j = length(words[i]); j < 4; j++) out = out "0000"
                for (j = 1; j <= length(words[i]); j++) {
                    d = index("0123456789abcdef", tolower(substr(words[i], j, 1))) - 1
                    out = out bits(d, 4)
                }
            }
            return out
        }
        function ipv6(addr,    pos,head,tail,missing,t,i,v4) {
            if (index(addr, ".")) {
                t = addr
                sub(/^.*:/, "", t)
                if (t == addr || ipv4(t) == "") return ""
                split(t, v4, /\./)
                addr = substr(addr, 1, length(addr) - length(t)) sprintf("%x:%x", v4[1]*256+v4[2], v4[3]*256+v4[4])
            }
            pos = index(addr, "::")
            if (!pos) {
                head = hextets(addr)
                return length(head) == 128 ? head : ""
            }
            head = hextets(substr(addr, 1, pos-1))
            tail = hextets(substr(addr, pos+2))
            missing = 128 - length(head) - length(tail)
            if (head == "!" || tail == "!" || missing < 16) return ""
            for (i = 0; i < missing; i++) head = head "0"
            return head tail
        }
        # A prefix set represents its union. Collapse siblings as soon as both are present.
        function covered(seen, key) {
            while (length(key) >= 2) {
                if (key in seen) return 1
                key = substr(key, 1, length(key)-1)
            }
            return 0
        }
        function remember(seen, key,    parent,other) {
            if (covered(seen, key)) return
            while (length(key) > 2) {
                parent = substr(key, 1, length(key)-1)
                other = parent (substr(key, length(key)) == "1" ? "0" : "1")
                if (!(other in seen)) break
                delete seen[other]
                key = parent
            }
            seen[key] = 1
        }
        function family_prefix(addr, prefix,    binary,version) {
            version = index(addr, ":") ? 6 : 4
            binary = version == 6 ? ipv6(addr) : ipv4(addr)
            if (binary == "" || prefix !~ /^[0-9]+$/ || prefix+0 > length(binary)) return ""
            return version ":" substr(binary, 1, prefix+0)
        }
        function invalid() { bad = 1; exit }
        FNR == 1 { sub(/^\357\273\277/, "") }
        {
            sub(/#.*/, ""); line = trim($0)
            if (line == "") next
            if (FILENAME == ARGV[2]) {
                external_lines[++external_count] = line
                next
            }
            equal = index(line, "=")
            if (!equal) invalid()
            key = toupper(trim(substr(line, 1, equal-1)))
            if (key !~ /^[A-Z0-9_]+$/ || key ~ /^INCLUDE/) invalid()
            val = trim(substr(line, equal+1))
            quote = substr(val, 1, 1)
            if (quote == "\"" || quote == sprintf("%c", 39)) {
                if (length(val) < 2 || substr(val, length(val)) != quote) invalid()
                val = substr(val, 2, length(val)-2)
            }
            property(key, val)
        }
        END {
            if (bad || scope !~ /^(ipv4|ipv6|both)$/) print "MANUAL", 0
            else evaluate()
        }
        function property(key, val) {
            if (key == "ACCESS_LIST") inline_rules[++inline_count] = val
            else if (key == "ACCESS_LIST_FILE") {
                if (++files > 1) invalid()
                reference = val
            } else if (key == "NET_CONN_IP_STACK") {
                if (++stacks > 1 || !((val == "0" && scope == "ipv4") || (val == "1" && scope == "both") || (val == "2" && scope == "ipv6"))) invalid()
            } else if (key ~ /^(ACCESS_LIST|LSNR_INVITED_IP|LSNR_DENIED_IP)/) invalid()
        }
        function parse_rule(line,    f,n,i,operation,addr,mask,key,prefix,binary) {
            n = split(line, f, ",")
            if (n != 3 && n != 4) return 0
            for (i=1; i<=n; i++) f[i]=trim(f[i])
            operation=tolower(f[1]); addr=f[2]; mask=f[3]
            if (operation !~ /^(permit|deny)$/ || (n == 4 && f[4] !~ /^[0-9]+$/)) return 0
            if (index(addr, ":")) prefix=mask
            else {
                binary=ipv4(mask)
                if (binary == "" || binary !~ /^1*0*$/) return 0
                sub(/0*$/, "", binary)
                prefix=length(binary)
            }
            key=family_prefix(addr, prefix)
            if (key == "") return 0
            net[++total]=key
            rules[total]=line
            action[total]=operation
            return 1
        }
        function evaluate_order(priority, family,    sweep,i,key,seen,permits,denied) {
            for (sweep=0; sweep <= priority; sweep++) {
                for (i=1; i<=total; i++) {
                    key=net[i]
                    if (substr(key,1,2) != family || covered(seen,key)) continue
                    if (priority && (action[i] == "deny") != sweep) continue
                    if (action[i] == "permit") {
                        remember(permits,key)
                        judge_range(family, length(key)-2)
                    }
                    else denied=1
                    remember(seen,key)
                }
            }
            return denied && (family in seen) && !(family in permits)
        }
        # The acceptable range is the institution criterion; there is no built-in default.
        function judge_range(family, len,    min,width) {
            min = ENVIRON[family == "4:" ? "CIIP_ALTIBASE_D10_MIN_PREFIX_IPV4" : "CIIP_ALTIBASE_D10_MIN_PREFIX_IPV6"]
            width = family == "4:" ? 32 : 128
            if (!((family, len) in shown)) {
                shown[family, len] = 1
                lengths[family] = lengths[family] (lengths[family] == "" ? "" : ",") "/" len
            }
            if (min !~ /^[1-9][0-9]?[0-9]?$/ || min+0 > width) unjudged=1
            else if (len < min+0) below=1
        }
        function verdict(priority) {
            below=0; unjudged=0
            if (scope != "ipv6" && !evaluate_order(priority, "4:")) return "VULNERABLE"
            if (scope != "ipv4" && !evaluate_order(priority, "6:")) return "VULNERABLE"
            return below ? "VULNERABLE" : (unjudged ? "MANUAL" : "GOOD")
        }
        function evaluate(    i,n,line,ordered,prioritized) {
            if ((reference != "") != (ARGC == 3) || (reference != "" && reference !~ /^\//) ||
                (order != "" && order != "first-match" && order != "permit-priority")) { print "MANUAL", 0; return }
            n = reference != "" ? external_count : inline_count
            for (i=1; i<=n; i++) {
                line = reference != "" ? external_lines[i] : inline_rules[i]
                if (line != "" && (total >= 1024 || !parse_rule(line))) { print "MANUAL", 0; return }
            }
            ordered = verdict(0)
            prioritized = verdict(1)
            print (order == "first-match" ? ordered : (order == "permit-priority" ? prioritized : (ordered == prioritized ? ordered : "MANUAL"))), total+0, (lengths["4:"] == "" ? "-" : lengths["4:"]), (lengths["6:"] == "" ? "-" : lengths["6:"])
            for (i=1; i<=total; i++) print "- ACCESS_LIST=" rules[i]
        }
    ' "${copies[@]}"
)

# Inspect a selected, approved copy of the active DB listener configuration.

diagnose_dbms_access_policy() {
    local result="MANUAL" status="수동진단" count evidence="- 설정 사본: 미지정" scan permit4 permit6
    local summary="실행 중인 리스너의 설정 사본과 주소 체계(ipv4, ipv6, both)를 확인하고 기관 승인 주소 목록과 대조하세요."
    if (( $# > 0 )); then
        if [[ -L "$1" ]]; then evidence="- 입력 경로: 심볼릭 링크"
        elif [[ ! -f "$1" || ! -r "$1" ]]; then evidence="- 설정 사본: 읽기 불가"
        elif [[ "${CIIP_D10_ACTIVE_CONFIG:-0}" != 1 ]]; then
            evidence=$'- 설정 사본: 확인\n- 실행 인스턴스 적용 여부: 미확인'
        else
            evidence="- 설정 판독: 확인 불가"
        fi
    fi
    if [[ $# -ge 1 && $# -le 2 && "${CIIP_D10_ACTIVE_CONFIG:-0}" == 1 ]] &&
        scan="$(inspect_listener_policy "${CIIP_D10_ADDRESS_FAMILY:-}" "$@" 2>/dev/null)"; then
        read -r result count permit4 permit6 <<< "$scan"
        evidence="- 확인한 IP 규칙: ${count}개"
        if [[ "$scan" == *$'\n'* ]]; then evidence+=$'\n'"${scan#*$'\n'}"; fi
        case "$result" in
            GOOD)
                status="양호"
                summary="제공된 설정에서 지정 주소 범위에 대한 접속 제한을 확인했습니다."
                ;;
            VULNERABLE)
                status="취약"
                summary="제공된 설정에서 지정 주소로만 접속을 제한하는 규칙이 적용되지 않았거나 허용 범위가 지정한 기관 기준보다 넓습니다."
                ;;
            MANUAL)
                evidence+=$'\n- 설정 판독: 확인 불가 (구문 또는 적용 범위 확인 필요)'
                summary="적용된 리스너의 주소 체계, 규칙 순서와 외부 허용 목록을 확인한 뒤 기관 승인 주소와 대조하세요. 자동 판정하려면 CIIP_ALTIBASE_D10_MIN_PREFIX_IPV4(1~32), CIIP_ALTIBASE_D10_MIN_PREFIX_IPV6(1~128) 중 점검 주소 체계에 필요한 값을 지정하세요."
                ;;
        esac
        if [[ -n "${permit4:-}" ]]; then
            summary+=" 유효 허용 규칙의 프리픽스 길이: IPv4 ${permit4}, IPv6 ${permit6}. 적용 기준(최소 프리픽스): IPv4 ${CIIP_ALTIBASE_D10_MIN_PREFIX_IPV4:-미지정}, IPv6 ${CIIP_ALTIBASE_D10_MIN_PREFIX_IPV6:-미지정}."
        fi
    fi
    # Shown for review only. A file found on disk does not prove what the running instance uses.
    local access_keys='ACCESS_LIST(_FILE)?|NET_CONN_IP_STACK'
    if (( $# == 0 )) && [[ "${ALTIBASE_HOME:-}" == /* ]]; then
        evidence="- 실행 인스턴스 적용 여부: 미확인"
        listener_rules_display "${ALTIBASE_HOME%/}/conf/altibase.properties" "$access_keys"
    elif (( $# > 0 )) && [[ "$result" == MANUAL && ! -L "$1" && -f "$1" && -r "$1" && "$evidence" != *"- ACCESS_LIST="* ]]; then
        listener_rules_display "$1" "$access_keys"
    fi
    if (( $# > 0 )); then listener_config_raw "$1"
    elif [[ "${ALTIBASE_HOME:-}" == /* ]]; then listener_config_raw "${ALTIBASE_HOME%/}/conf/altibase.properties"; fi
    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

ITEM_ID="D-10"
ITEM_NAME="원격에서 DB 서버로의 접속 제한"
GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

# 대화형 단독 실행에서는 주소 체계에 필요한 기관 기준(최소 프리픽스)을 한 번 묻는다.
ask_prefix_policy() {
    local family name reply shown=0
    for family in 4 6; do
        case "${CIIP_D10_ADDRESS_FAMILY:-}" in both|"ipv$family") ;; *) continue ;; esac
        name="CIIP_ALTIBASE_D10_MIN_PREFIX_IPV$family"
        [[ -z "${!name:-}" ]] || continue
        if (( ! shown )); then
            shown=1
            altibase_preview "$ITEM_ID" "$scratch"
        fi
        printf '기관이 허용하는 IPv%s 최소 프리픽스 길이(%s)를 입력하세요. Enter 또는 EOF는 생략합니다.\n' "$family" "$name" >&2 || :
        if ! ciip_read_input_line reply; then : > "$scratch/eof"; return 0; fi
        [[ -z "$reply" ]] || export "$name=$reply"
    done
}

altibase_check() {
    diagnose_dbms_access_policy "$@"
    # 설정 검사가 끝났는데 기준이 없어 남은 수동진단만 다시 판정한다.
    if ! is_runall_mode && [[ -z "${prefix_asked:-}" && "${altibase_record[3]}" == MANUAL && "${altibase_record[4]}" == *'프리픽스 길이:'* ]]; then
        prefix_asked=1
        ask_prefix_policy
        diagnose_dbms_access_policy "$@"
    fi
}
altibase_run "$@"
