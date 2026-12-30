# Extract named WebtoB 5 sections without evaluating any configuration text.
# Rows: section, entry, key (@ for the entry itself), value, quoted, line number.
function invalid() { failed=1; exit 1 }
# Sections whose entries are all commented out are valid; NODE and VHOST must not be empty.
function finish_entry() { if ((section=="NODE" || section=="VHOST") && !entry) invalid() }
function token(value, quoted,   upper) {
    if (value ~ /[[:cntrl:]]/ || (!quoted && toupper(value)=="*INCLUDE")) invalid()
    if (await_value) {
        if (!quoted && (value=="=" || value=="," || value ~ /^\*/)) invalid()
        if (wanted[key] && (!section_filter || section==section_filter)) {
            if (used[section SUBSEP entry SUBSEP key]++) invalid()
            print section,entry,key,value,quoted,NR
        }
        await_value=0; key=""; return
    }
    if (!quoted && value=="=") {
        if (!pending || !entry) invalid()
        key=toupper(pending); pending=""; await_value=1; return
    }
    if (pending) {
        entry=pending; pending=""; entries++
        if (!section || (section=="NODE" && node_names[entry]++)) invalid()
        if (!section_filter || section==section_filter) print section,entry,"@","","",pending_line
    }
    if (!quoted && value ~ /^\*[A-Za-z][A-Za-z0-9_]*$/) {
        finish_entry(); section=toupper(substr(value,2)); entry=""; return
    }
    if (!quoted && value==",") return
    if (quoted || !section || value !~ /^[A-Za-z0-9_.-]+$/) invalid()
    pending=value; pending_line=NR
}
BEGIN {
    if (keys=="") {
        keys=ENVIRON["CIIP_WEBTOB_KEYS"]
        section_filter=ENVIRON["CIIP_WEBTOB_SECTION"]
    }
    OFS="\t"; n=split(keys,items,","); for (i=1;i<=n;i++) wanted[items[i]]=1
}
{
    line=$0
    if (NR==1) sub(/^\357\273\277/,"",line)
    sub(/\r$/,"",line)
    for (i=1;i<=length(line);i++) {
        c=substr(line,i,1)
        if (quote) {
            if (c==quote) { token(word,1); word=""; quote="" }
            else word=word c
        } else if (c=="\"" || c==sprintf("%c",39)) {
            if (word!="") invalid()
            quote=c
        } else if (c ~ /[[:space:]#,=]/) {
            if (word!="") { token(word,0); word="" }
            if (c=="#") break
            if (c=="=" || c==",") token(c,0)
        } else word=word c
    }
    if (quote) invalid()
    if (word!="") { token(word,0); word="" }
}
END {
    if (failed || await_value || quote || !section) exit 1
    if (pending) { entry=pending; entries++; if (section=="NODE" && node_names[entry]++) exit 1; if (!section_filter || section==section_filter) print section,entry,"@","","",pending_line }
    if (!entries || ((section=="NODE" || section=="VHOST") && !entry)) exit 1
}
