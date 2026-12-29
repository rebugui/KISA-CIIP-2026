# Read service and access policies from a validated WebtoB 6 setting tree.
function collection(p,kind) { if ((p in typ) && typ[p]!=kind) fail() }
function nonblank(p,key) { if (!textvalue(p SUBSEP key)) fail(); return val[p,key] }
function listeners(strict,    i,p,k) {
    http=SUBSEP "server" SUBSEP "http"; servers=http SUBSEP "http_servers"
    if (typ[servers]!="[" || !count[servers]) fail()
    for (i=1;i<=count[servers];i++) {
        p=servers SUBSEP i; k=p SUBSEP "name"
        if (textvalue(k)) listener_names[val[k]]++
    }
    if (strict) for (i=1;i<=count[servers];i++) {
        p=servers SUBSEP i
        if (!textvalue(p SUBSEP "name") || listener_names[val[p,"name"]]!=1 || !valid_vhosts(p)) fail()
    }
}
function alias_scope(p,    a,i,k) {
    a=p SUBSEP "common_config"; collection(a,"{"); a=a SUBSEP "alias"; collection(a,"[")
    for (i=1;i<=count[a];i++) {
        k=a SUBSEP i
        if (!textvalue(k) || !(val[k] in aliases)) fail()
        has_alias=1
    }
}
function inspect_aliases(    a,i,p,n,url,path,s,j,vh) {
    listeners(1)
    a=SUBSEP "alias"; collection(a,"{"); a=a SUBSEP "alias_list"; collection(a,"[")
    for (i=1;i<=count[a];i++) {
        p=a SUBSEP i; n=nonblank(p,"name"); url=nonblank(p,"url"); path=nonblank(p,"real_path")
        if (n in aliases || substr(url,1,1)!="/" || substr(path,length(path))!="/") fail()
        aliases[n]=n "\t" url "\t" path
    }
    alias_scope(http)
    for (i=1;i<=count[servers];i++) {
        s=servers SUBSEP i; alias_scope(s); vh=s SUBSEP "vhosts"
        for (j=1;j<=count[vh];j++) alias_scope(vh SUBSEP j)
    }
    if (query=="active_alias") print has_alias+0
    else for (n in aliases) print aliases[n]
}
# One name on several listeners is one host; listeners without a VHOST share the default.
function inspect_hosts(    i,j,p,vh,key,seen,total) {
    listeners(0)
    for (i=1;i<=count[servers];i++) {
        p=servers SUBSEP i; if (!valid_vhosts(p)) fail()
        vh=p SUBSEP "vhosts"
        if (!count[vh]) { if (!seen[""]++) total++ }
        for (j=1;j<=count[vh];j++) {
            key=tolower(val[vh,j,"host_name",1])
            if (!seen[key]++) total++
        }
    }
    print total+0
}
# The structured log target schema is not supported; only its absence is confirmed.
function inspect_logs(    p,parts,n) {
    listeners(0)
    for (p in typ) {
        n=split(p,parts,SUBSEP)
        if (tolower(parts[n]) ~ /log/) fail()
    }
}
function inspect_routes(    dest,groups,i,p,n,backend,j,rules,kind,s,rule,route,endpoint,k) {
    listeners(1); dest=SUBSEP "destination"; s=SUBSEP "service"
    if (typ[dest]!="{" || typ[s]!="{") fail()
    dest=dest SUBSEP "reverse_proxy"; collection(dest,"{")
    groups=dest SUBSEP "reverse_proxy_group"; collection(groups,"[")
    for (i=1;i<=count[groups];i++) {
        p=groups SUBSEP i; n=nonblank(p,"name"); if (n in backends) fail()
        backend=p SUBSEP "reverse_proxy_server"; if (typ[backend]!="[") fail()
        backends[n]=backend
    }
    for (k=1;k<=2;k++) {
        kind=(k==1?"uri":"ext"); rules=s SUBSEP kind
        if (!(rules in typ)) rules=SUBSEP kind
        collection(rules,"[")
        for (i=1;i<=count[rules];i++) {
            p=rules SUBSEP i; dest=p SUBSEP "destination"
            if (nonblank(dest,"type")!="REVERSE_PROXY") continue
            n=nonblank(dest,"target"); if (!(n in backends)) fail()
            backend=backends[n]; if (!count[backend]) fail()
            route=nonblank(p,"name") "|" nonblank(p SUBSEP "match","target")
            if (val[p,"name"] ~ /\|/ || val[p SUBSEP "match","target"] ~ /\|/) fail()
            for (j=1;j<=count[backend];j++) {
                endpoint=nonblank(backend SUBSEP j,"address"); if (endpoint ~ /\|/) fail()
                records[route "|" endpoint]=1
            }
        }
    }
    for (r in records) print r
}
function inspect_fcgi(    s,i,p,j,vh,n,groups,fcgi,backend,k,kind,rules,dest,matchp,matchtype,targets,t,scoped,active) {
    listeners(1); nonblank(SUBSEP "node","name"); scoped["*"]=1
    for (i=1;i<=count[servers];i++) {
        s=servers SUBSEP i; n=nonblank(s,"name"); scoped[n]=1; vh=s SUBSEP "vhosts"
        for (j=1;j<=count[vh];j++) scoped[n "." nonblank(vh SUBSEP j,"name")]=1
    }
    dest=SUBSEP "destination"; if (typ[dest]!="{") fail()
    fcgi=dest SUBSEP "fcgi"; groups=fcgi SUBSEP "fcgi_group"
    if ((fcgi in typ) && (typ[fcgi]!="{" || typ[groups]!="[" || !count[groups])) fail()
    for (i=1;i<=count[groups];i++) {
        p=groups SUBSEP i; n=nonblank(p,"name"); if (n in fcgi_groups) fail()
        fcgi_groups[n]=1; backend=p SUBSEP "fcgi_server"
        if (typ[backend]!="[" || !count[backend]) fail()
        for (j=1;j<=count[backend];j++) { nonblank(backend SUBSEP j,"name"); nonblank(backend SUBSEP j,"address") }
    }
    s=SUBSEP "service"; if (typ[s]!="{") fail()
    for (k=1;k<=2;k++) {
        kind=(k==1?"uri":"ext"); rules=s SUBSEP kind; collection(rules,"[")
        for (i=1;i<=count[rules];i++) {
            p=rules SUBSEP i; dest=p SUBSEP "destination"; t=nonblank(dest,"type"); n=nonblank(dest,"target")
            if (t !~ /^(HTMLS|JEUS|REVERSE_PROXY|FCGI)$/) fail()
            if (t!="FCGI") continue
            if (!(n in fcgi_groups)) fail()
            matchp=p SUBSEP "match"; nonblank(matchp,"target"); matchtype=matchp SUBSEP "type"
            if ((matchtype in typ) && (!textvalue(matchtype) || val[matchtype] !~ /^(exact|prefix|regex)$/)) fail()
            targets=p SUBSEP "target_http_servers"
            if (targets in typ) {
                if (typ[targets]!="[" || !count[targets]) fail()
                for (j=1;j<=count[targets];j++) if (!textvalue(targets SUBSEP j) || !(val[targets,j] in scoped)) fail()
            }
            active=1
        }
    }
    print active+0 "\t" (count[groups]?1:0)
}
function policy_method(p,    white,list,k,i,m,allowed,known,dav,writes) {
    if (val[p,"policy"]!="method_only") return "UNKNOWN"
    white=((p SUBSEP "method_whitelist") in typ)
    if (white==((p SUBSEP "method_blacklist") in typ)) return "UNKNOWN"
    list=p SUBSEP (white?"method_whitelist":"method_blacklist")
    if (typ[list]!="[" || !count[list]) return "UNKNOWN"
    split("GET POST HEAD OPTIONS PUT DELETE CONNECT TRACE PATCH PROPFIND PROPPATCH COPY MOVE MKCOL LOCK UNLOCK",known," ")
    for (i in known) allowed[known[i]]=(white?0:1)
    for (i=1;i<=count[list];i++) {
        k=list SUBSEP i; m=val[k]
        if (!textvalue(k) || !(m in allowed)) return "UNKNOWN"
        allowed[m]=(white?1:0)
    }
    for (m in allowed) if (allowed[m]) {
        if (m ~ /^(PROPFIND|PROPPATCH|COPY|MOVE|MKCOL|LOCK|UNLOCK)$/) dav=1
        if (m=="PUT" || m=="DELETE") writes=1
    }
    return dav?"ENABLED":(writes?"UNKNOWN":"DISABLED")
}
function record_reference(name,    method) {
    method=((name in methods) ? methods[name] : "UNKNOWN")
    seen_methods[++refs]=method
    if (method!="DISABLED") not_disabled=1
}
function inspect_methods(    destination,service,directory,access,list,p,i,n,s,vh,j,ref,default_ref,k,at,namesp) {
    nonblank(SUBSEP "node","name"); listeners(0)
    destination=SUBSEP "destination"; service=SUBSEP "service"; directory=SUBSEP "directory"
    if (typ[destination]!="{" || typ[service]!="{" || ((directory in typ) && typ[directory]!="{")) { print "UNKNOWN"; return }
    for (p in typ) {
        if (substr(p,length(p)-6)!=SUBSEP "access" || index(p,SUBSEP "access" SUBSEP)) continue
        if (index(p,destination SUBSEP)==1) { print "UNKNOWN"; return }
        if (index(p,service SUBSEP)==1 || index(p,directory SUBSEP)==1) {
            overrides[++override_count]=(typ[p]=="s"?val[p]:"")
        }
    }
    access=SUBSEP "access"; collection(access,"{"); list=access SUBSEP "access_list"; collection(list,"[")
    for (i=1;i<=count[list];i++) {
        p=list SUBSEP i; n=nonblank(p,"name"); if (n in methods) fail()
        methods[n]=policy_method(p)
    }
    n="#default_server_access"; if (!(n in methods)) methods[n]="DISABLED"
    default_ref=common_value(http,"access","s",n)
    for (i=1;i<=count[servers];i++) {
        s=servers SUBSEP i
        if (!textvalue(s SUBSEP "name") || listener_names[val[s,"name"]]!=1 || !valid_vhosts(s)) {
            record_reference(""); continue
        }
        ref=common_value(s,"access","s",default_ref); record_reference(ref)
        vh=s SUBSEP "vhosts"
        for (j=1;j<=count[vh];j++) record_reference(common_value(vh SUBSEP j,"access","s",ref))
    }
    for (i=1;i<=override_count;i++) record_reference(overrides[i])
    if (override_count && not_disabled) { print "UNKNOWN"; return }
    for (i=1;i<=refs;i++) print seen_methods[i]
}
# Display fields from the validated snapshot, independently of the verdict.
function display_config(    node,list,i,j,p,k,values,field,entry) {
    node=SUBSEP "node"
    if (query=="display_limit") {
        k=node SUBSEP "limit_request_body_size"
        print "NODE " val[node,"name"] ", limit_request_body_size=" ((k in typ)?val[k]:"미지정")
    } else if (query=="display_alias") {
        list=SUBSEP "alias" SUBSEP "alias_list"
        for (i=1;i<=count[list];i++) {
            p=list SUBSEP i
            print "별칭 선언 " val[p,"name"] ": " val[p,"url"] " → 실제 경로: " val[p,"real_path"]
        }
    } else if (query=="display_CGI") {
        list=SUBSEP "destination" SUBSEP "fcgi" SUBSEP "fcgi_group"
        for (i=1;i<=count[list];i++) {
            p=list SUBSEP i; k=p SUBSEP "fcgi_server"
            for (j=1;j<=count[k];j++) print "FCGI 그룹 " val[p,"name"] ", 서버: " val[k,j,"name"]
        }
    } else if (query=="display_methods") {
        list=SUBSEP "access" SUBSEP "access_list"
        for (i=1;i<=count[list];i++) {
            p=list SUBSEP i
            if (!textvalue(p SUBSEP "name")) continue
            for (field=1;field<=2;field++) {
                entry=(field==1?"method_whitelist":"method_blacklist")
                k=p SUBSEP entry; values=""
                for (j=1;j<=count[k];j++) if (textvalue(k SUBSEP j))
                    values=values (length(values)?", ":"") val[k,j]
                if (length(values)) print "NODE " val[node,"name"] ", ACCESS " val[p,"name"] ", " entry "=" values
            }
        }
    }
}
END {
    if (bad) exit 1
    if (query ~ /^display_/) display_config()
    else if (query=="active_alias" || query=="aliases") inspect_aliases()
    else if (query=="routes") inspect_routes()
    else if (query=="hosts") inspect_hosts()
    else if (query=="logs") inspect_logs()
    else if (query=="CGI") inspect_fcgi()
    else if (query=="methods") inspect_methods()
    else fail()
}
