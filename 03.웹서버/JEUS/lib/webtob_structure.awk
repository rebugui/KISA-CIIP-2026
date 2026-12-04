# Read bounded configuration snapshots and emit bounded fields from supported JSON and YAML.
# JSON paths use SUBSEP, which is rejected in configuration strings.
function fail() { bad=1; exit 1 }
function ws() { while (substr(doc,pos,1) ~ /[ \r\n\t]/) pos++ }
function take(s) { ws(); if (substr(doc,pos,1)!=s) return 0; pos++; return 1 }
function hexword(    i,n,h) {
    if (pos+3>length(doc)) fail()
    for (i=0;i<4;i++) {
        h=index("0123456789abcdef",tolower(substr(doc,pos++,1)))-1
        if (h<0) fail()
        n=n*16+h
    }
    return n
}
function unicode_bytes(    n,low) {
    n=hexword()
    if (n>=55296 && n<=56319) {
        if (substr(doc,pos,2)!="\\u") fail()
        pos+=2; low=hexword(); if (low<56320 || low>57343) fail()
        n=65536+(n-55296)*1024+low-56320
    } else if (n>=56320 && n<=57343) fail()
    if (n<32 || n==127) fail()
    if (n<128) return sprintf("%c",n)
    if (n<2048) return sprintf("%c%c",192+int(n/64),128+n%64)
    if (n<65536) return sprintf("%c%c%c",224+int(n/4096),128+int(n/64)%64,128+n%64)
    return sprintf("%c%c%c%c",240+int(n/262144),128+int(n/4096)%64,128+int(n/64)%64,128+n%64)
}
function stringval(    c,s) {
    if (!take("\"")) fail()
    while (pos<=length(doc)) {
        c=substr(doc,pos++,1)
        if (c=="\"") return s
        if (c=="\\") {
            c=substr(doc,pos++,1)
            if (c=="u") { s=s unicode_bytes(); continue }
            if (c!="\\" && c!="/" && c!="\"") fail()
        }
        if (c ~ /[[:cntrl:]]/) fail()
        s=s c
    }
    fail()
}
function flow_atom(is_key,    c,start,q) {
    ws(); c=substr(doc,pos,1)
    if (c=="\"") return stringval()
    if (c=="\047") {
        q=++pos; while (pos<=length(doc) && substr(doc,pos,1)!="\047") pos++
        if (pos>length(doc)) fail()
        return substr(doc,q,pos++-q)
    }
    start=pos
    while (pos<=length(doc)) {
        c=substr(doc,pos,1)
        if (c ~ /[][ ,}]/ || (is_key && c==":")) break
        if (c !~ /[a-zA-Z0-9_.\/:-]/) fail()
        pos++
    }
    if (pos==start) fail()
    return substr(doc,start,pos-start)
}
function parse(path,depth,   c,idx,key,start,closing,child) {
    ws(); if (depth>64) fail()
    c=substr(doc,pos,1)
    if (c=="{" || c=="[") {
        pos++; typ[path]=c; closing=(c=="{" ? "}" : "]")
        if (take(closing)) return
        do {
            if (c=="{") { key=(mode=="yaml" ? flow_atom(1) : stringval()); if (!take(":")) fail() } else key=++idx
            child=path SUBSEP key
            if (child in typ) fail()
            parse(child,depth+1)
        } while (take(","))
        if (!take(closing)) fail()
        count[path]=idx; return
    }
    if (c=="\"") { typ[path]="s"; val[path]=stringval(); return }
    if (mode=="yaml") {
        val[path]=flow_atom(0)
        if (c=="\047") { typ[path]="s"; return }
    } else {
        start=pos
        while (pos<=length(doc) && substr(doc,pos,1) ~ /[0-9a-z.Ee+\-]/) pos++
        val[path]=substr(doc,start,pos-start)
    }
    if (val[path] ~ /^(true|false)$/) typ[path]="b"
    else if (val[path]=="null") typ[path]="null"
    else if (val[path] ~ /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([Ee][+-]?[0-9]+)?$/) {
        if (tolower(sprintf("%g",val[path]+0)) ~ /inf|nan/) fail()
        typ[path]="n"
    }
    else if (mode=="yaml") {
        if (ambiguous_yaml(val[path]) || tolower(val[path]) ~ /^[-+]?\.(inf|nan)$/) fail()
        if (tolower(val[path])=="null" || val[path]=="~") { typ[path]="null"; return }
        typ[path]="s"
    }
    else fail()
}
BEGIN { pos=1 }
NR==1 { sub(/^\357\273\277/,"") }
# Leave YAML tags with type-dependent spelling for manual review when they
# cannot safely be treated as unquoted text (dates, octal, hex, sexagesimal).
function ambiguous_yaml(s) {
    return s ~ /^[-+]?(0[xX][0-9A-Fa-f_]+|0[bB][01_]+|[0-9][0-9_]*(:[0-9_]+)+|[0-9][0-9_]*_[0-9_]+|0[0-9_]+|\.[0-9]+)$/ ||
           s ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?([Tt ].*)?$/
}
function yaml_scalar(path,s) {
    if (tolower(s)=="null" || s=="~") { typ[path]="null"; return }
    if (ambiguous_yaml(s)) fail()
    if (tolower(s) ~ /^[-+]?\.(inf|nan)$/) fail()
    if (s ~ /^["{\[]/ || s ~ /^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([Ee][+-]?[0-9]+)?)$/) {
        doc=s; pos=1; parse(path,0); ws(); if (pos<=length(doc)) fail()
    } else {
        if (s ~ /^\047[^\047]*\047$/) s=substr(s,2,length(s)-2)
        else if (s !~ /^[a-zA-Z0-9_.\/:-]+$/ || s ~ /^[-?:]$/) fail()
        typ[path]="s"; val[path]=s
    }
}
function yaml_key(path,line,level,   sep,key,child,raw) {
    if (!match(line,/^[A-Za-z_][A-Za-z0-9_.-]*:([ ]|$)/)) fail()
    sep=index(line,":"); key=substr(line,1,sep-1); raw=substr(line,sep+1); sub(/^ +/,"",raw)
    child=path SUBSEP key; if (child in typ) fail()
    if (!length(raw)) { typ[child]="pending"; stack[level+1]=child; maxlevel=level+1 }
    else yaml_scalar(child,raw)
}
mode=="yaml" {
    sub(/\r$/,""); if ($0 ~ /^ *(#.*)?$/) next
    if ($0=="---" && !started) { if (document_marker++) fail(); next }
    if ($0=="..." && started && !ended) { ended=1; next }
    if (ended || $0 ~ /[[:cntrl:]]/) fail()
    started=1; match($0,/^ */); spaces=RLENGTH; physical=spaces/2
    if (spaces%2 || physical>64) fail()
    line=substr($0,spaces+1); sub(/ +$/,"",line); sequence=(line ~ /^- /)
    # A block sequence may start directly beneath its mapping key at the
    # same column. Its elements still occupy one logical nesting level.
    for (prior in indentless)
        if (prior+0>physical || (prior+0==physical && !sequence)) delete indentless[prior]
    level=physical
    for (prior in indentless) if (prior+0<=physical) level++
    if (sequence && !(physical in indentless) && level+1==maxlevel &&
        typ[stack[level]]=="{" && typ[stack[level+1]]=="pending") {
        indentless[physical]=1; level++
    }
    if (level>maxlevel || level>64) fail()
    path=stack[level]; expected=(sequence?"[":"{")
    if (typ[path]=="" || typ[path]=="pending") typ[path]=expected
    if (typ[path]!=expected) fail()
    maxlevel=level
    if (sequence) {
        child=path SUBSEP (++count[path]); sub(/^- +/,"",line)
        if (line ~ /^[A-Za-z_][A-Za-z0-9_.-]*:([ ]|$)/) {
            typ[child]="{"; stack[level+1]=child; maxlevel=level+1
            yaml_key(child,line,level+1)
        } else yaml_scalar(child,line)
    } else yaml_key(path,line,level)
    next
}
mode=="json" { doc=doc $0 "\n"; next }
END {
    if (bad) exit 1
    if (mode=="json") {
        parse("",0); ws(); if (pos<=length(doc)) fail()
        webtob_emit()
    } else if (mode=="yaml") {
        for (key in typ) if (typ[key]=="pending") fail()
        webtob_emit()
    }
}
