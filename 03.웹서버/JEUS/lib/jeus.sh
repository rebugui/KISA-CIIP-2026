#!/bin/bash
source "$SCRIPT_DIR/lib/web_xml.sh" || return 1

jeus_facts() {
    web_xml_facts "$SCRIPT_DIR/lib/jeus_facts.xsl" "$@"
}

jeus_accounts() (
    local control="$1" descriptor="$2" approved="$3" facts result tmp
    if [[ "$control" == names ]]; then result="MANUAL 0 0"; else result="MANUAL 0 0 1"; fi
    tmp=$(mktemp -d) || exit 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    if ! jeus_facts accounts "$descriptor" > "$tmp/accounts" ||
       ! web_snapshot "$approved" "$tmp/approved"; then echo "$result"; return; fi
    LC_ALL=C awk -F '\t' -v control="$control" -v fallback="$result" '
        function classify(setting,   n,a,alg,size,width) {
            if (setting=="WEAK" || setting=="UNKNOWN") return setting
            n=split(setting,a,":"); alg=toupper(a[1])
            if (alg ~ /^S?SHA-[0-9]+$/) sub(/-/,"",alg)
            if (n!=6 || a[2]<1) return "UNKNOWN"
            if (alg ~ /^(BASE64|MD5|SMD5|SHA1|SSHA1|DES|DESEDE)$/) return "WEAK"
            if (a[4]!="true" || a[5]!="true" || a[6]!="true" || a[2]%4 || a[3]>2) return "UNKNOWN"
            size=a[2]/4*3-a[3]
            if (alg=="SHA") return size==20?"WEAK":"UNKNOWN"
            if (alg !~ /^S?SHA(256|384|512)$/) return "UNKNOWN"
            width=substr(alg,length(alg)-2)/8
            return ((alg ~ /^SSHA/ && size>width) || (alg !~ /^SSHA/ && size==width)) ? "STRONG" : "UNKNOWN"
        }
        FILENAME==ARGV[1] {
            if (NF!=2 || !$1 || $1 in accounts) invalid=1
            accounts[$1]=$2; next
        }
        { sub(/\r$/,""); if (!($0 in accounts) || seen[$0]++) invalid=1
          count++; if (control=="names") weak+=(tolower($0) ~ /^(administrator|admin|root|jeus|manager|superuser)([_.-]?[0-9]+)?$/)
          else { state=classify(accounts[$0]); weak+=(state=="WEAK"); strong+=(state=="STRONG"); unknown+=(state=="UNKNOWN") } }
        END {
            if (!count || invalid) { print fallback; exit }
            verdict=weak?"VULNERABLE":(unknown?"MANUAL":"GOOD")
            if (control=="names") print verdict,count,weak+0; else print verdict,strong+0,weak+0,unknown+0
        }' "$tmp/accounts" "$tmp/approved"
)

jeus_index() {
    local file value checked=0 enabled=0 partial=0 verdict=MANUAL
    for file in "$@"; do
        if value=$(jeus_facts index "$file") && [[ "$value" =~ ^[01]$ ]]; then
            checked=$((checked+1)); enabled=$((enabled+value))
        else partial=$((partial+1)); fi
    done
    if ((enabled)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d\n' "$verdict" "$checked" "$enabled" "$partial"
}

jeus_mappings() (
    local policy="$1" file checked=0 total=0 excess=0 partial=0 metrics count unmatched verdict=MANUAL tmp
    shift
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    if ! web_snapshot "$policy" "$tmp/policy" ||
       ! awk -F '\t' 'NF!=2 || $1=="" || seen[$0]++ {exit 1}' "$tmp/policy"; then echo "MANUAL 0 0 0 1"; return; fi
    for file in "$@"; do
        if jeus_facts mappings "$file" > "$tmp/records"; then
            metrics=$(awk 'FILENAME==ARGV[1] {allow[$0]=1; next}
                !seen[$0]++ {n++; if (!($0 in allow)) unmatched++}
                END {print n+0,unmatched+0}' "$tmp/policy" "$tmp/records")
            read -r count unmatched <<< "$metrics"
            checked=$((checked+1)); total=$((total+count)); excess=$((excess+unmatched))
        else partial=$((partial+1)); fi
    done
    if ((excess)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d %d\n' "$verdict" "$checked" "$total" "$excess" "$partial"
)

jeus_aliases() (
    shift
    local file value checked=0 enabled=0 partial=0 roots=0 links=0 unavailable=0 verdict=MANUAL tmp
    tmp=$(mktemp) || exit 1
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    while (( $# )); do
        if [[ "$1" == --document-root ]]; then
            (( $# >= 2 )) || return 1
            file="$2"; shift 2
            if [[ -L "$file" ]]; then links=$((links+1)); unavailable=$((unavailable+1))
            elif [[ "$file" != /* || ! -d "$file" || "$file" == / ]] ||
                 ! find "$file" -type l -print0 > "$tmp" 2>/dev/null; then unavailable=$((unavailable+1))
            else
                roots=$((roots+1))
                while IFS= read -r -d '' value; do links=$((links+1)); done < "$tmp"
            fi
        else
            if value=$(jeus_facts alias "$1") && [[ "$value" =~ ^[01]$ ]]; then
                checked=$((checked+1)); enabled=$((enabled+value))
            else partial=$((partial+1)); fi
            shift
        fi
    done
    if ((enabled)); then verdict=VULNERABLE
    elif (( checked && roots && !partial && !links && !unavailable )); then verdict=GOOD; fi
    printf '%s %d %d %d %d %d %d\n' "$verdict" "$checked" "$enabled" "$partial" "$roots" "$links" "$unavailable"
)
