# Emit only fields required for the requested control. All paths are relative
# to the input's parsed root. Missing or unsupported scopes require review.
function textvalue(p) { return typ[p]=="s" && val[p] ~ /[^[:space:]]/ && val[p] !~ /[[:cntrl:]]/ }
function common_value(p,key,kind,fallback,    group,field) {
    group=p SUBSEP "common_config"; field=group SUBSEP key
    if (typ[p]!="{" || ((group in typ) && typ[group]!="{")) return ""
    if (!(field in typ)) return fallback
    if (kind=="s") return textvalue(field)?val[field]:""
    return typ[field]==kind?val[field]:""
}
function valid_vhosts(s,    a,i,p,n,h,j,k,host,names,hosts) {
    a=s SUBSEP "vhosts"
    if (!(a in typ)) return 1
    if (typ[a]!="[") return 0
    for (i=1;i<=count[a];i++) {
        p=a SUBSEP i; n=p SUBSEP "name"; h=p SUBSEP "host_name"
        if (!textvalue(n) || names[val[n]]++ || typ[h]!="[" || !count[h]) return 0
        for (j=1;j<=count[h];j++) {
            k=h SUBSEP j
            if (!textvalue(k) || val[k] ~ /[\200-\377]/) return 0
            host=tolower(val[k]); gsub(/^[[:space:]]+|[[:space:]]+$/,"",host)
            if (hosts[host]++) return 0
        }
    }
    return 1
}
function observe(value) {
    if (query=="roots") print value
    else if (!length(value)) incomplete=1
    else if (value=="true") enabled=1
}
function inspect_scopes(    http,servers,k,kind,fallback,i,p,n,setting,vh,j) {
    http=SUBSEP "server" SUBSEP "http"; servers=http SUBSEP "http_servers"
    if (typ[servers]!="[" || !count[servers]) fail()
    if (query=="roots") { k="doc_root"; kind="s"; fallback="docs" }
    else { k="enable_directory_index"; kind="b"; fallback="false" }
    fallback=common_value(http,k,kind,fallback)
    if (!length(fallback)) fail()
    for (i=1;i<=count[servers];i++) names[val[servers,i,"name"]]++
    for (i=1;i<=count[servers];i++) {
        p=servers SUBSEP i; n=p SUBSEP "name"
        if (!textvalue(n) || names[val[n]]!=1) { observe(""); continue }
        setting=common_value(p,k,kind,fallback)
        if (!valid_vhosts(p)) {
            if (query=="index") observe(setting)
            observe(""); continue
        }
        observe(setting)
        vh=p SUBSEP "vhosts"
        for (j=1;j<=count[vh];j++) observe(common_value(vh SUBSEP j,k,kind,setting))
    }
    if (query=="index") printf "%d\t%d\n",enabled,incomplete
}
function webtob_emit(    p,n,v) {
    if (external_policy) return
    if (query=="roots" || query=="index") { inspect_scopes(); return }
    if (query=="limit") {
        p=SUBSEP "node"; n=p SUBSEP "name"; v=p SUBSEP "limit_request_body_size"
        if (!textvalue(n) || length(val[n])>127) fail()
        if (!(v in typ)) { print "UNLIMITED"; return }
        if (typ[v]!="n" || val[v] !~ /^(0|[1-9][0-9]*)$/ || val[v]+0>2147483647) fail()
        print (val[v]+0>0 ? "LIMITED":"UNLIMITED")
        return
    }
    fail()
}
