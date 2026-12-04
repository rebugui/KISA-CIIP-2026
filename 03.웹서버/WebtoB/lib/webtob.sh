#!/bin/bash
source "$SCRIPT_DIR/lib/webtob_native.sh" || return 1

webtob_index_text() {
    LC_ALL=C awk -v keys=OPTIONS -f "$SCRIPT_DIR/lib/webtob_text.awk" "$1" > "$2" || return 1
    LC_ALL=C awk -F '\t' '
        $1=="NODE" && $3=="@" { nodes++ }
        $3=="OPTIONS" && $1 ~ /^(NODE|VHOST|URI|URL|DIRECTORY)$/ {
            if (!$5 || $4 ~ /[^a-zA-Z0-9_,+ \t-]/) exit 1
            n=split(toupper($4),pieces,/[,[:space:]]+/); yes=no=0
            for (i=1;i<=n;i++) {
                token=pieces[i]; sub(/^[-+]/,"",token)
                if (token!="INDEX" && token!="INDEXES" &&
                    !(token=="ALL" && ($1=="NODE" || $1=="VHOST"))) continue
                if (substr(pieces[i],1,1)=="-") no=1; else yes=1
            }
            if (yes && no) exit 1
            if (yes) enabled=1
        }
        END { if (!nodes) exit 1; print enabled+0,0 }
    ' "$2"
}

webtob_limit_text() {
    LC_ALL=C awk -v keys=LIMITREQUESTBODY,MAXDECHUNKSIZE -v section_filter=NODE \
        -f "$SCRIPT_DIR/lib/webtob_text.awk" "$1" > "$2" || return 1
    awk -F '\t' '
        $3=="@" { nodes[$2]=1; next }
        $4 !~ /^[0-9]+$/ || length($4)>19 { exit 1 }
        $3=="LIMITREQUESTBODY" { body[$2]=$4 }
        $3=="MAXDECHUNKSIZE" { chunk[$2]=$4 }
        END {
            if (!length(nodes)) exit 1
            for (node in nodes) print (body[node]+0==0?"UNLIMITED":chunk[node]+0>0?"LIMITED":"UNKNOWN")
        }
    ' "$2"
}

webtob_file_facts() {
    local mode="$1" file="$2" tmp="$3" format
    webtob_snapshot "$file" "$tmp/config" || return 1
    format=$(webtob_format "$file" "$tmp/config") || return 1
    if [[ "$format" != text ]]; then webtob_query "$mode" "$format" "$tmp/config"; return; fi
    case "$mode" in
        index) webtob_index_text "$tmp/config" "$tmp/rows" ;;
        limit) webtob_limit_text "$tmp/config" "$tmp/rows" ;;
        *) return 1 ;;
    esac
}
