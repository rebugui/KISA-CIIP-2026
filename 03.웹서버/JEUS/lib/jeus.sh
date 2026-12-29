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
    local -a runner=(env LC_ALL=C)
    if declare -F command_exec >/dev/null; then runner=(command_exec LC_ALL=C); fi
    local rc=0
    "${runner[@]}" awk -F '\t' -v control="$control" -v fallback="$result" '
        function classify(setting,   n,a,alg,size,width) {
            if (setting=="WEAK" || setting=="UNKNOWN") return setting
            n=split(setting,a,":"); alg=toupper(a[1])
            if (alg ~ /^S?SHA-[0-9]+$/) sub(/-/,"",alg)
            if (n!=6 || a[2]<1) return "UNKNOWN"
            if (alg ~ /^(BASE64|MD5|SMD5)$/) return "WEAK"
            if (alg ~ /^(SHA1|SSHA1|DES|DESEDE)$/) return "UNKNOWN"
            if (a[4]!="true" || a[5]!="true" || a[6]!="true" || a[2]%4 || a[3]>2) return "UNKNOWN"
            size=a[2]/4*3-a[3]
            if (alg=="SHA") return "UNKNOWN"
            if (alg !~ /^S?SHA(256|384|512)$/) return "UNKNOWN"
            width=substr(alg,length(alg)-2)/8
            return ((alg ~ /^SSHA/ && size>width) || (alg !~ /^SSHA/ && size==width)) ? "STRONG" : "UNKNOWN"
        }
        FILENAME==ARGV[1] {
            if (NF!=2 || !$1 || $1 in accounts) invalid=1
            accounts[$1]=$2; next
        }
        { sub(/\r$/,""); if (!($0 in accounts) || seen[$0]++) invalid=1
          count++; if (control=="names") {
              listed=(tolower($0) ~ /^(administrator|admin|root|jeus|manager|superuser|test)([_.-]?[0-9]+)?$/)
              weak+=listed; unsure+=(!listed && tolower($0) ~ /(^|[_.-])(administrator|admin|root|jeus|manager|superuser)|(administrator|admin|root|jeus|manager|superuser)([_.-]?[0-9]+)?($|[_.-])/)
          }
          else { state=classify(accounts[$0]); weak+=(state=="WEAK"); strong+=(state=="STRONG"); unknown+=(state=="UNKNOWN") } }
        END {
            if (!count || invalid) { print fallback; exit 3 }
            verdict=weak?"VULNERABLE":((unknown || unsure)?"MANUAL":"GOOD")
            if (control=="names") print verdict,count,weak+0; else print verdict,strong+0,weak+0,unknown+0
        }' "$tmp/accounts" "$tmp/approved" || rc=$?
    # Invalid input already produced the original manual-review result.
    if (( rc == 3 )); then return 0; fi
    if (( rc != 0 )); then return "$rc"; fi
    if declare -F command_read >/dev/null; then command_read "$tmp/approved"; fi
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
    local -a runner=()
    if declare -F command_exec >/dev/null; then runner=(command_exec); fi
    local policy="$1" file checked=0 total=0 excess=0 partial=0 metrics count unmatched verdict=MANUAL tmp
    shift
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    if ! web_snapshot "$policy" "$tmp/policy" ||
       ! ${runner[@]+"${runner[@]}"} awk -F '\t' '{sub(/\r$/,"")} NF!=2 || $1=="" || seen[$0]++ {exit 1}' "$tmp/policy"; then echo "MANUAL 0 0 0 1"; return; fi
    if declare -F command_read >/dev/null; then command_read "$tmp/policy"; fi
    for file in "$@"; do
        if jeus_facts mappings "$file" > "$tmp/records"; then
            metrics=$(awk 'FILENAME==ARGV[1] {sub(/\r$/,""); allow[$0]=1; next}
                !seen[$0]++ {n++; if (!($0 in allow)) unmatched++}
                END {print n+0,unmatched+0}' "$tmp/policy" "$tmp/records")
            read -r count unmatched <<< "$metrics"
            checked=$((checked+1)); total=$((total+count)); excess=$((excess+unmatched))
        else partial=$((partial+1)); fi
    done
    if ((excess)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d %d\n' "$verdict" "$checked" "$total" "$excess" "$partial"
)

jeus_proxy() {
    shift 2
    local file count checked=0 observed=0 partial=0 result=MANUAL
    for file in "$@"; do
        if count=$(jeus_facts proxy "$file") && [[ "$count" =~ ^[0-9]+$ ]]; then
            checked=$((checked+1)); observed=$((observed+count))
        else partial=$((partial+1)); fi
    done
    printf '%s %d %d 0 %d\n' "$result" "$checked" "$observed" "$partial"
}

jeus_aliases() (
    shift
    local -a runner=()
    if declare -F command_exec >/dev/null; then runner=(command_exec); fi
    local file value checked=0 enabled=0 partial=0 roots=0 links=0 unavailable=0 verdict=MANUAL tmp
    tmp=$(mktemp) || exit 1
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    while (( $# )); do
        if [[ "$1" == --document-root ]]; then
            (( $# >= 2 )) || return 1
            file="$2"; shift 2
            if [[ -L "$file" ]]; then links=$((links+1)); unavailable=$((unavailable+1))
            elif [[ "$file" != /* || ! -d "$file" || "$file" == / ]] ||
                 ! ${runner[@]+"${runner[@]}"} find "$file" -type l -print0 > "$tmp" 2>/dev/null; then unavailable=$((unavailable+1))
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

# Fallback without a parser: a readable regular file holding a data source outside XML comments.
jeus_holds_data_source() {
    [[ -f "$1" && ! -L "$1" && -r "$1" ]] || return 1
    local -a runner=()
    if declare -F command_exec >/dev/null; then runner=(command_exec LC_ALL=C); else runner=(env LC_ALL=C); fi
    "${runner[@]}" awk '
        {
            line=$0
            while (line != "") {
                at=index(line, comment ? "-->" : "<!--")
                if (!comment) text=text (at ? substr(line,1,at-1) : line)
                if (!at) break
                line=substr(line, at+(comment ? 3 : 4)); comment=!comment
            }
            text=text "\n"
        }
        END { exit text !~ /<([A-Za-z0-9_-]+:)?data-source([[:space:]\/>]|$)/ }
    ' "$1"
}

jeus_datasources() (
    local -a runner=()
    if declare -F command_exec >/dev/null; then runner=(command_exec); fi
    local policy="$1" file expected=domain perms exposed=0 checked=0 excess=0 incomplete=0
    local tmp metrics missing unapproved count approved=1 verdict=MANUAL sources=0 root
    shift
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    : > "$tmp/domain"
    if ! web_snapshot "$policy" "$tmp/policy" || ! ${runner[@]+"${runner[@]}"} awk '{sub(/\r$/,"")} !NF || /^[[:space:]]|[[:space:]]$/ {exit 1}' "$tmp/policy"; then
        approved=0; incomplete=1; : > "$tmp/policy"
    elif declare -F command_read >/dev/null &&
         command_exec awk '/[=@?#]|:\/\// {exit 1}' "$tmp/policy"; then
        command_read "$tmp/policy"
    fi
    for file in "$@"; do
        perms=$(${runner[@]+"${runner[@]}"} stat -c %a -- "$file" 2>/dev/null ||
                ${runner[@]+"${runner[@]}"} stat -f %Lp "$file" 2>/dev/null) || perms=""
        root=$(jeus_facts root "$file") || root=""
        if [[ "$root" != "$expected" ]]; then
            # A missing or failing parser must not hide an exposed domain configuration.
            if [[ -z "$root" && "$expected" == domain && "$perms" =~ ^[0-7]{3,4}$ ]] &&
               (( 8#$perms & 07037 )) && jeus_holds_data_source "$file"; then exposed=$((exposed+1)); fi
            incomplete=$((incomplete+1)); expected=jeus-web-dd; continue
        fi
        if [[ ! "$perms" =~ ^[0-7]{3,4}$ ]]; then incomplete=$((incomplete+1)); expected=jeus-web-dd; continue; fi
        if ! jeus_facts data "$file" > "$tmp/facts"; then
            # An unreadable domain configuration may hold data sources.
            if [[ "$expected" == domain ]] && (( 8#$perms & 07037 )) &&
                jeus_holds_data_source "$file"; then exposed=$((exposed+1)); fi
            incomplete=$((incomplete+1)); expected=jeus-web-dd; continue
        fi
        if metrics=$(LC_ALL=C awk -F '\t' -v kind="$expected" -v approved="$approved" '
            FILENAME==ARGV[1] { sub(/\r$/,""); allow[$0]=1; next }
            FILENAME==ARGV[2] { domain[$0]=1; next }
            $1=="P" { partial=1 }
            $1=="D" { if (kind=="domain" && $2 in records) invalid=1; records[$2]=1 }
            $1=="B" && ($2 ~ /^(jdbc\/|\/jdbc\/|java:comp\/env\/jdbc\/)/ || $3 ~ /^(jdbc\/|\/jdbc\/|java:comp\/env\/jdbc\/)/ || $3 in domain) {
                if ($3=="") partial=1; else records[$3]=1
            }
            END {
                if (invalid) exit 1
                for (name in records) { n++; if (approved && !(name in allow)) excess++ }
                print partial+0,excess+0,n+0
            }' "$tmp/policy" "$tmp/domain" "$tmp/facts"); then
            read -r missing unapproved count <<< "$metrics"
            sources=$((sources+count))
            incomplete=$((incomplete+missing)); checked=$((checked+1-missing)); excess=$((excess+unapproved))
            local holds=$count
            if [[ "$expected" == domain ]]; then holds=$((count+missing)); fi
            if ((holds && (8#$perms & 07037))); then exposed=$((exposed+1))
            elif ((holds && (8#$perms & 0140))); then incomplete=$((incomplete+1)); fi
            if [[ "$expected" == domain ]]; then awk -F '\t' '$1=="D" {print $2}' "$tmp/facts" > "$tmp/domain"; fi
        else incomplete=$((incomplete+1)); fi
        expected=jeus-web-dd
    done
    if ((exposed || excess)); then verdict=VULNERABLE
    elif ((checked && sources && !incomplete)); then verdict=GOOD; fi
    printf '%s %d %d %d %d\n' "$verdict" "$checked" "$exposed" "$excess" "$incomplete"
)

# Existence checks only, beside the reviewed domain files and log directories.
web_main_config_missing() {
    local path accounts other found dir
    # accounts.xml alone does not cover the main configuration beside it.
    for path in "$@"; do
        [[ "${path##*/}" == accounts.xml ]] || continue
        dir="${path%/*}"
        case "$dir" in
            */security) dir="${dir%/security}" ;;
            */security/*) dir="${dir%/security/*}" ;;
        esac
        # security may sit under config or beside it.
        for other in "$dir/domain.xml" "$dir/config/domain.xml"; do
            [[ -e "$other" ]] || continue
            found=0
            for path in "$@"; do [[ "$path" -ef "$other" ]] && found=1; done
            (( found )) || return 0
        done
    done
    for path in "$@"; do
        [[ "${path##*/}" == domain.xml ]] || continue
        accounts="${path%/*}/security"
        dir="${path%/*}"
        [[ "$dir" != */config ]] || dir="${dir%/config}"
        for other in "$accounts/accounts.xml" "$accounts"/*/accounts.xml \
                     "$dir/security/accounts.xml" "$dir/security"/*/accounts.xml; do
            [[ -e "$other" ]] || continue
            found=0
            for path in "$@"; do [[ "$path" -ef "$other" ]] && found=1; done
            (( found )) || return 0
        done
    done
    return 1
}

web_log_other_targets() {
    local directory other path known
    for directory in "$@"; do
        directory="${directory%/}"
        [[ "$directory" == */servers/*/logs ]] || continue
        for other in "${directory%/*/logs}"/*/logs; do
            [[ -d "$other" ]] || continue
            known=0
            for path in "$@"; do [[ "$path" -ef "$other" ]] && known=1; done
            (( known )) || return 0
        done
    done
    return 1
}
