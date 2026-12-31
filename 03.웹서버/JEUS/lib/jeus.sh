#!/bin/bash
source "$SCRIPT_DIR/lib/web_xml.sh" || return 1

# One installed domain is the review target. Several domains need an explicit choice.
# jeus_hidden_note names the folders that kept the script from choosing. Its lines start with a newline.
jeus_hidden_note=""
if [[ -z "${CIIP_JEUS_SECURITY_DIR:-}" && "${JEUS_HOME:-}" == /* ]]; then
    jeus_domains=()
    for jeus_domain in "${JEUS_HOME%/}"/domains/*/config/security/SYSTEM_DOMAIN "${JEUS_HOME%/}"/*/config/security/SYSTEM_DOMAIN; do
        [[ ! -d "$jeus_domain" ]] || jeus_domains+=("$jeus_domain")
    done
    # A folder that this account cannot open may be another domain.
    if [[ -d "${JEUS_HOME%/}/domains" && ! -r "${JEUS_HOME%/}/domains" && -x "${JEUS_HOME%/}/domains" ]]; then
        ciip_display_name jeus_domain "${JEUS_HOME%/}/domains"
        jeus_hidden_note+=$'\n'"- 도메인을 고르지 못함: $jeus_domain 폴더의 목록을 읽을 수 없음"
    fi
    for jeus_domain in "${JEUS_HOME%/}"/domains "${JEUS_HOME%/}"/domains/* \
                       "${JEUS_HOME%/}"/domains/*/config "${JEUS_HOME%/}"/domains/*/config/security; do
        # A file system mounted on domains has this root-only folder. It is not a domain.
        [[ "$jeus_domain" != */domains/lost+found ]] || continue
        if [[ -d "$jeus_domain" && ! -x "$jeus_domain" || -L "$jeus_domain" && ! -e "$jeus_domain" ]]; then
            ciip_display_name jeus_domain "$jeus_domain"
            jeus_hidden_note+=$'\n'"- 도메인을 고르지 못함: $jeus_domain 폴더를 열 수 없음"
        fi
    done
    if (( ${#jeus_domains[@]} == 1 )) && [[ -z "$jeus_hidden_note" ]]; then export CIIP_JEUS_SECURITY_DIR="${jeus_domains[0]}"; fi
fi

# Sets jeus_domain_dir to the reviewed domain. Fails when another installed domain could be the target.
jeus_find_domain() {
    local security="${CIIP_JEUS_SECURITY_DIR:-}" other
    jeus_domain_dir=""
    security="${security%/}"
    [[ "$security" == /*/config/security/SYSTEM_DOMAIN && -d "$security" ]] || return 1
    security="${security%/config/security/SYSTEM_DOMAIN}"
    if [[ -n "${jeus_domains[0]:-}" ]]; then
        for other in "${JEUS_HOME%/}"/domains/*/config/domain.xml "${JEUS_HOME%/}"/*/config/domain.xml; do
            [[ ! -e "$other" || "$other" -ef "$security/config/domain.xml" ]] || return 1
        done
    fi
    jeus_domain_dir="$security"
}

jeus_facts() {
    web_xml_facts "$SCRIPT_DIR/lib/jeus_facts.xsl" "$@"
}

# The first line contains the existing counters. Later lines describe the inputs.
jeus_append_details() {
    local report="$1" line
    if [[ "$report" == *$'\n'* ]]; then evidence+=$'\n'"${report#*$'\n'}"; fi
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -s "$CIIP_COMMAND_LOG.xml-error" ]]; then
        while IFS= read -r line; do
            evidence+=$'\n'"- XML 확인 불가: $line"
        done < "$CIIP_COMMAND_LOG.xml-error"
    fi
    return 0
}

jeus_accounts() (
    local control="$1" descriptor="$2" approved="$3" facts result tmp
    if [[ "$control" == names ]]; then result="MANUAL 0 0"; else result="MANUAL 0 0 1"; fi
    tmp=$(mktemp -d) || exit 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    if ! jeus_facts accounts "$descriptor" > "$tmp/accounts"; then echo "$result"; return; fi
    local list="$tmp/approved"
    # An unavailable list must not leave partially copied names in the comparison.
    if ! web_snapshot "$approved" "$list"; then list=/dev/null; fi
    local -a runner=(env LC_ALL=C)
    if declare -F command_exec >/dev/null; then runner=(command_exec LC_ALL=C); fi
    local rc=0
    "${runner[@]}" CIIP_CONTROL="$control" CIIP_FALLBACK="$result" CIIP_REPORT_NAMES="${CIIP_COMMAND_LOG:+1}" awk -F '\t' '
        BEGIN { control=ENVIRON["CIIP_CONTROL"]; fallback=ENVIRON["CIIP_FALLBACK"] }
        function storage(setting,state) {
            if (setting=="WEAK") return "평문"
            if (state=="WEAK") return "기준 미달"
            return state=="STRONG" ? "SHA-256 이상" : "확인 필요"
        }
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
            account_names[++total]=$1; accounts[$1]=$2; next
        }
        { sub(/\r$/,""); if (!($0 in accounts) || seen[$0]++) invalid=1
          count++; if (control=="names") {
              listed=(tolower($0) ~ /^(administrator|admin|root|jeus|manager|superuser|test)([_.-]?[0-9]+)?$/)
              label=listed ? "기본·일반적인 이름" : "기본 목록 외"
              weak+=listed; unsure+=(!listed && tolower($0) ~ /(^|[_.-])(administrator|admin|root|jeus|manager|superuser)|(administrator|admin|root|jeus|manager|superuser)([_.-]?[0-9]+)?($|[_.-])/)
          }
          else { state=classify(accounts[$0]); weak+=(state=="WEAK"); strong+=(state=="STRONG"); unknown+=(state=="UNKNOWN")
                 label="저장 형식 " storage(accounts[$0],state) }
          name=$0; gsub(/[[:cntrl:]]/,"?",name)
          rows[count]="- 관리자 " name ": " label }
        END {
            if (!count || invalid) {
                print fallback
                if (!invalid && ENVIRON["CIIP_REPORT_NAMES"]=="1") for (i=1;i<=total;i++) {
                    name=account_names[i]; setting=accounts[name]; gsub(/[[:cntrl:]]/,"?",name)
                    print "- 계정(관리자 승인 미확인): " name (control=="names"?"":", 저장 형식 " storage(setting,classify(setting)))
                }
                exit 3
            }
            verdict=weak?"VULNERABLE":((unknown || unsure)?"MANUAL":"GOOD")
            if (control=="names") print verdict,count,weak+0; else print verdict,strong+0,weak+0,unknown+0
            if (ENVIRON["CIIP_REPORT_NAMES"]=="1") for (i=1;i<=count;i++) print rows[i]
        }' "$tmp/accounts" "$list" || rc=$?
    # Invalid input already produced the original manual-review result.
    if (( rc == 3 )); then return 0; fi
    if (( rc != 0 )); then return "$rc"; fi
    if declare -F command_read >/dev/null; then command_read "$tmp/approved"; fi
)

jeus_path_note() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local shown_path
    ciip_display_name shown_path "$2"
    details+=$'\n'"${3:-}- $1: $shown_path"
}

jeus_index() {
    local file value checked=0 enabled=0 partial=0 verdict=MANUAL details=""
    for file in "$@"; do
        if value=$(jeus_facts index "$file") && [[ "$value" =~ ^[01]$ ]]; then
            checked=$((checked+1)); enabled=$((enabled+value))
            if (( value )); then jeus_path_note "리스팅 허용" "$file"; fi
        else
            partial=$((partial+1))
            jeus_path_note "리스팅 설정 확인 불가" "$file"
        fi
    done
    if ((enabled)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d%s\n' "$verdict" "$checked" "$enabled" "$partial" "${CIIP_COMMAND_LOG:+$details}"
}

jeus_mappings() (
    local details=""
    local -a runner=()
    if declare -F command_exec >/dev/null; then runner=(command_exec); fi
    local policy="$1" file checked=0 total=0 excess=0 partial=0 approved=1 metrics count unmatched verdict=MANUAL tmp
    shift
    tmp=$(mktemp -d) || return 1
    trap "$(printf 'rm -rf -- %q' "$tmp")" EXIT
    if ! web_snapshot "$policy" "$tmp/policy" ||
       ! ${runner[@]+"${runner[@]}"} awk -F '\t' '{sub(/\r$/,"")} NF!=2 || $1=="" || seen[$0]++ {exit 1}' "$tmp/policy"; then
        # Without a usable list the mappings are only shown, never compared.
        approved=0; partial=1; : > "$tmp/policy"
        if [[ -n "$policy" ]]; then jeus_path_note "승인 매핑 목록 확인 불가" "$policy"
        else details=$'\n- 승인 매핑 목록: 미지정'; fi
    elif declare -F command_read >/dev/null; then command_read "$tmp/policy"; fi
    for file in "$@"; do
        if jeus_facts mappings "$file" > "$tmp/records"; then
            metrics=$(CIIP_APPROVED="$approved" awk 'BEGIN {approved=ENVIRON["CIIP_APPROVED"]+0}
                FILENAME==ARGV[1] {sub(/\r$/,""); allow[$0]=1; next}
                !seen[$0]++ {
                    n++; if (approved && !($0 in allow)) unmatched++
                    rows[n]=(!approved ? "승인 미확인" : $0 in allow ? "승인" : "미승인") " 매핑: " $0
                }
                END {
                    print n+0,unmatched+0
                    for (i=1;i<=n;i++) { gsub(/[[:cntrl:]]/," ",rows[i]); print "  - " rows[i] }
                }' "$tmp/policy" "$tmp/records")
            read -r count unmatched <<< "$metrics"
            jeus_path_note "서술자" "$file"
            if [[ "$metrics" == *$'\n'* ]]; then details+=$'\n'"${metrics#*$'\n'}"; fi
            checked=$((checked+1)); total=$((total+count)); excess=$((excess+unmatched))
        else
            partial=$((partial+1))
            jeus_path_note "매핑 확인 불가" "$file"
        fi
    done
    if ((excess)); then verdict=VULNERABLE; elif ((checked && !partial)); then verdict=GOOD; fi
    printf '%s %d %d %d %d%s\n' "$verdict" "$checked" "$total" "$excess" "$partial" "${CIIP_COMMAND_LOG:+$details}"
)

jeus_proxy() {
    shift 2
    local file count facts checked=0 observed=0 partial=0 result=MANUAL details=""
    for file in "$@"; do
        if facts=$(jeus_facts proxy "$file") && [[ "${facts%%$'\n'*}" =~ ^[0-9]+$ ]]; then
            count=${facts%%$'\n'*}
            checked=$((checked+1)); observed=$((observed+count))
            jeus_path_note "프록시 후보 ${count}건" "$file"
            details+="${facts#"$count"}"
        else
            partial=$((partial+1))
            jeus_path_note "프록시 설정 확인 불가" "$file"
        fi
    done
    printf '%s %d %d 0 %d%s\n' "$result" "$checked" "$observed" "$partial" "${CIIP_COMMAND_LOG:+$details}"
}

jeus_aliases() (
    shift
    local details=""
    local -a runner=()
    if declare -F command_exec >/dev/null; then runner=(command_exec); fi
    local file value facts checked=0 enabled=0 partial=0 roots=0 links=0 unavailable=0 verdict=MANUAL tmp
    tmp=$(mktemp) || exit 1
    trap "$(printf 'rm -f -- %q' "$tmp")" EXIT
    while (( $# )); do
        if [[ "$1" == --document-root ]]; then
            (( $# >= 2 )) || return 1
            file="$2"; shift 2
            jeus_path_note "서비스 루트" "$file"
            if [[ -L "$file" ]]; then links=$((links+1)); unavailable=$((unavailable+1))
            elif [[ "$file" != /* || ! -d "$file" || "$file" == / ]] ||
                 ! ${runner[@]+"${runner[@]}"} find "$file" -type l -print0 > "$tmp" 2>/dev/null; then
                unavailable=$((unavailable+1))
                details+=$'\n  - 링크 조회 불가'
            else
                roots=$((roots+1))
                while IFS= read -r -d '' value; do
                    links=$((links+1))
                    jeus_path_note "링크" "$value" "  "
                done < "$tmp"
            fi
        else
            if facts=$(jeus_facts alias "$1") && [[ "${facts%%$'\n'*}" =~ ^[01]$ ]]; then
                value=${facts%%$'\n'*}
                checked=$((checked+1)); enabled=$((enabled+value))
                if (( value )); then jeus_path_note "별칭 사용" "$1"; fi
                details+="${facts#"$value"}"
            else
                partial=$((partial+1))
                jeus_path_note "별칭 설정 확인 불가" "$1"
            fi
            shift
        fi
    done
    if ((enabled)); then verdict=VULNERABLE
    elif (( checked && roots && !partial && !links && !unavailable )); then verdict=GOOD; fi
    printf '%s %d %d %d %d %d %d%s\n' "$verdict" "$checked" "$enabled" "$partial" "$roots" "$links" "$unavailable" "${CIIP_COMMAND_LOG:+$details}"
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
    local details=""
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
        if [[ -n "$policy" ]]; then jeus_path_note "승인 목록 확인 불가" "$policy"
        else details+=$'\n- 승인 목록: 미지정'; fi
    elif declare -F command_read >/dev/null &&
         command_exec awk '/[=@?#]|:\/\// {exit 1}' "$tmp/policy"; then
        command_read "$tmp/policy"
    fi
    for file in "$@"; do
        perms=$(${runner[@]+"${runner[@]}"} stat -c %a -- "$file" 2>/dev/null ||
                ${runner[@]+"${runner[@]}"} stat -f %Lp "$file" 2>/dev/null) || perms=""
        root=$(jeus_facts root "$file") || root=""
        jeus_path_note "설정 파일" "$file"
        if [[ "$perms" =~ ^[0-7]{3,4}$ ]]; then details+=" (권한 $perms)"
        else details+=" (권한 확인 불가)"; fi
        if [[ "$root" != "$expected" ]]; then
            details+=$'\n'"  - $expected 형식 확인 불가"
            # A missing or failing parser must not hide an exposed domain configuration.
            if [[ -z "$root" && "$expected" == domain && "$perms" =~ ^[0-7]{3,4}$ ]] &&
               (( 8#$perms & 07037 )) && jeus_holds_data_source "$file"; then exposed=$((exposed+1)); fi
            incomplete=$((incomplete+1)); expected=jeus-web-dd; continue
        fi
        if [[ ! "$perms" =~ ^[0-7]{3,4}$ ]]; then incomplete=$((incomplete+1)); expected=jeus-web-dd; continue; fi
        if ! jeus_facts data "$file" > "$tmp/facts"; then
            details+=$'\n  - 연결 설정 읽기 실패'
            # An unreadable domain configuration may hold data sources.
            if [[ "$expected" == domain ]] && (( 8#$perms & 07037 )) &&
                jeus_holds_data_source "$file"; then exposed=$((exposed+1)); fi
            incomplete=$((incomplete+1)); expected=jeus-web-dd; continue
        fi
        if metrics=$(LC_ALL=C CIIP_KIND="$expected" CIIP_APPROVED="$approved" awk -F '\t' '
            BEGIN { kind=ENVIRON["CIIP_KIND"]; approved=ENVIRON["CIIP_APPROVED"] }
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
                for (name in records) if (!approved || !(name in allow)) {
                    shown=name; gsub(/[[:cntrl:]]/,"?",shown)
                    print "  - " (approved ? "미승인" : "승인 미확인") " 연결: " shown
                }
            }' "$tmp/policy" "$tmp/domain" "$tmp/facts"); then
            read -r missing unapproved count <<< "$metrics"
            if [[ "$metrics" == *$'\n'* ]]; then details+=$'\n'"${metrics#*$'\n'}"; fi
            sources=$((sources+count))
            incomplete=$((incomplete+missing)); checked=$((checked+1-missing)); excess=$((excess+unapproved))
            local holds=$count
            if [[ "$expected" == domain ]]; then holds=$((count+missing)); fi
            if ((holds && (8#$perms & 07037))); then exposed=$((exposed+1))
            elif ((holds && (8#$perms & 0140))); then incomplete=$((incomplete+1)); fi
            if [[ "$expected" == domain ]]; then awk -F '\t' '$1=="D" {print $2}' "$tmp/facts" > "$tmp/domain"; fi
        else
            incomplete=$((incomplete+1)); details+=$'\n  - 연결 설정 대조 불가'
        fi
        expected=jeus-web-dd
    done
    if ((exposed || excess)); then verdict=VULNERABLE
    elif ((checked && sources && !incomplete)); then verdict=GOOD; fi
    printf '%s %d %d %d %d%s\n' "$verdict" "$checked" "$exposed" "$excess" "$incomplete" "${CIIP_COMMAND_LOG:+$details}"
)

# Existence checks only, beside the reviewed domain files and log directories.
# Sets web_missing_config to the paths that the reviewed list left out.
web_main_config_missing() {
    local path accounts other found dir
    web_missing_config=""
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
            (( found )) || jeus_missing_config "$other"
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
            (( found )) || jeus_missing_config "$other"
        done
    done
    [[ -n "$web_missing_config" ]]
}

jeus_missing_config() {
    local shown="$1"
    ! declare -F ciip_display_name >/dev/null || ciip_display_name shown "$1"
    [[ "$web_missing_config"$'\n' == *"미포함: $shown"$'\n'* ]] ||
        web_missing_config+=$'\n'"- 함께 점검할 설정 파일 미포함: $shown"
}

web_log_other_targets() {
    local directory other path known missing=1
    for directory in "$@"; do
        directory="${directory%/}"
        [[ "$directory" == */servers/*/logs ]] || continue
        for other in "${directory%/*/logs}"/*/logs; do
            [[ -d "$other" ]] || continue
            known=0
            for path in "$@"; do [[ "$path" -ef "$other" ]] && known=1; done
            (( known )) || { missing=0; web_log_missing_note "$other"; }
        done
    done
    return "$missing"
}

# Additional files in the selected domain are inventory only. Never expand the verdict scope.
jeus_link_note() {
    local tree="$1" shown links arg previous=""
    shift
    [[ "$tree" == /* && -d "$tree" && ! -L "$tree" && ! "$tree" -ef / ]] || return 0
    for arg in "$@"; do
        if [[ "$previous" == --document-root && ( "$arg" -ef "$tree" || "$tree" == "${arg%/}/"* ) ]]; then return 0; fi
        previous=$arg
    done
    ciip_display_name shown "$tree"
    local -a web_source=(find "$tree" -type l -exec awk '
        BEGIN {
            for (i=1;i<ARGC;i++) {
                s=ARGV[i]; gsub(/\\/, "\\\\\\\\", s)
                gsub(/\n/, "\\n", s); gsub(/\r/, "\\r", s); gsub(/\t/, "\\t", s)
                print s
            }
            exit
        }' '{}' +)
    if ! links=$(ciip_web_filter awk 'NR<=10 {sample=sample (NR>1?", ":"") $0}
        END {print NR "건" (NR?" (최대 10건: " sample ")":"") }'); then links="확인 불가"; fi
    printf '\n- 참고 링크 [%s]: %s' "$shown" "$links"
}

jeus_domain_notes() (
    local mode="$1" label="$2" file arg rows shown line server tree name=web.xml found=0 skipped=0
    local jeus_domain_dir
    local -a files=()
    shift 2
    if ! jeus_find_domain || [[ ! -r "$jeus_domain_dir" || ! -x "$jeus_domain_dir" ]]; then
        printf '\n- 참고 %s: 확인 불가 (도메인 미확인)' "$label"
        return 0
    fi
    shopt -s nullglob
    case "$mode" in index|alias) name=jeus-web-dd.xml ;; esac
    if [[ "$mode" == alias ]]; then
        source "$SCRIPT_DIR/lib/web_service_state.sh" || exit
        jeus_link_note "${CIIP_JEUS_DOCUMENT_ROOT:-}" "$@"
    fi
    if [[ "$mode" == upload ]]; then
        files+=("$jeus_domain_dir/config/webcommon.xml" "$jeus_domain_dir/config/web.xml")
    fi
    for server in "$jeus_domain_dir"/servers/*; do
        [[ -d "$server" && ! -L "$server" ]] || continue
        tree="$server/webapps"
        if [[ "$mode" == upload ]]; then files+=("$server/config/webcommon.xml"); fi
        [[ -d "$tree" && ! -L "$tree" ]] || continue
        if [[ ! -r "$tree" || ! -x "$tree" ]]; then
            printf '\n- 참고 %s: 확인 불가 (webapps 접근 불가)' "$label"
            found=1
            continue
        fi
        if [[ "$mode" == alias ]]; then jeus_link_note "$tree" "$@"; fi
        for arg in "$tree"/*; do
            [[ -d "$arg" && ! -L "$arg" && ! -L "$arg/WEB-INF" ]] || continue
            files+=("$arg/WEB-INF/$name")
            if [[ "$mode" == upload ]]; then files+=("$arg/WEB-INF/webcommon.xml"); fi
        done
    done
    for file in ${files[@]+"${files[@]}"}; do
        [[ -e "$file" || -L "$file" ]] || continue
        for arg in "$@"; do
            if [[ "$arg" -ef "$file" ]]; then skipped=1; continue 2; fi
        done
        found=1
        ciip_display_name shown "$file"
        if ! rows=$(jeus_facts "note-$mode" "$file"); then rows="확인 불가"; fi
        while IFS= read -r line; do
            printf '\n- 참고 %s [%s]: %s' "$label" "$shown" "${line:-명시 설정 없음}"
        done <<< "$rows"
    done
    if (( ! found )); then
        if (( skipped )); then printf '\n- 참고 %s: 추가 서술자 없음' "$label"
        else printf '\n- 참고 %s: 확인 불가 (배포 서술자 미확인)' "$label"; fi
    fi
)
