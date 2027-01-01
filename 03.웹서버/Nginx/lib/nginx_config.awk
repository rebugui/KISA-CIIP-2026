# nginx -T prints each file once. Keep statements in file order, then expand
# include at its point of use before resolving inherited configuration.
function fail() { failed=1; exit 1 }
function add_word() {
    if (in_word) words[++n]=word
    in_word=0; word=""
}
function statement(boundary,    i,k) {
    add_word()
    if ((boundary=="}") != (n==0)) fail()
    k=file SUBSEP (++count[file])
    op[k]=boundary; at[k]=file ":" start
    name[k]=words[1]; first[k]=words[2]
    for (i=2;i<=n;i++) {
        val[k]=val[k] (i==2?"":" ") words[i]
        if (i>2) args[k]=args[k] (i==3?"":" ") words[i]
    }
    if (words[1]=="index") for (i=2;i<=n;i++) index_name[++index_count]=words[i]
    for (i=1;i<=n;i++) delete words[i]
    n=start=0
}
function pattern(path,    i,c,re) {
    re="^"
    for (i=1;i<=length(path);i++) {
        c=substr(path,i,1)
        if (c=="*") re=re "[^/]*"
        else if (c=="?") re=re "[^/]"
        else if (c=="[") fail()
        else re=re (index(".^$+(){}|\\",c)?"\\":"") c
    }
    return re "$"
}
function expand(f,    i,k,path,j,re,d,match_key) {
    if (busy[f] || !(f in known)) fail()
    busy[f]=seen[f]=1; d=depth+0
    for (i=1;i<=count[f];i++) {
        k=f SUBSEP i
        if (name[k]=="include") {
            path=val[k]
            if (path !~ /^\//) path=base path
            gsub(/\/\.\//,"/",path)
            if (path in known) expand(path)
            else if (path ~ /[*?]/) {
                re=pattern(path)
                for (j=1;j<=files;j++) if (list[j] ~ re) expand(list[j])
            } else fail()
        } else if (op[k]=="{") {
            stack[++depth]=++nodes
            parent[nodes]=stack[depth-1]+0
            block[nodes]=name[k]; origin[nodes]=k
            # First matching regex wins in each parent's ordered location list.
            # Keep walking shadowed includes for dump coverage, but ignore their
            # entire subtree when computing request handlers and inherited values.
            if (shadow[parent[nodes]]) shadow[nodes]=1
            else if (name[k]=="location" && first[k] ~ /^~/) {
                re=first[k] ~ /^~\*/ ? "~*" : "~"
                match_key=parent[nodes] SUBSEP re SUBSEP (first[k]==re ? args[k] : substr(first[k],length(re)+1))
                if (match_key in regex_seen) shadow[nodes]=1
                regex_seen[match_key]=1
            }
            if (shadow[nodes]) continue
            if (name[k]=="http" && depth==1) http=nodes
            if (name[k]=="server" && http && parent[nodes]==http) {
                server[nodes]=nodes; servers++
            } else server[nodes]=server[parent[nodes]]+0
            if (name[k]=="location" && val[k] ~ /^(\^~ )?\/$/) covered[parent[nodes]]=1
            if (name[k]=="if") {
                conditional[server[nodes]]=1
                if (tolower(val[k]) ~ /x[-_]forwarded[-_](proto|ssl|scheme)|front[-_]end[-_]https/) frontend=1
            }
            if (name[k] ~ /^(stream|mail)$/) other=1
        } else if (op[k]=="}") {
            if (depth<=d) fail()
            depth--
        } else {
            j=stack[depth]+0
            if (shadow[j]) continue
            field[j,name[k]]=k
            entry[j,++size[j]]=k
            if (name[k]=="alias" || name[k]=="root") field[j,"path"]=k
            if (name[k] ~ /^(proxy|fastcgi|grpc|scgi|uwsgi|cgi)_pass$/) gateway[j]=1
            if (name[k] ~ /^(js_content|js_header_filter|memcached_pass|perl|content_by_lua.*)$/) generated[j]=1
            if (name[k]=="listen") {
                if (args[k] ~ /(^| )(ssl|quic)( |$)/) tls[j]=1
                else plain[j]=1
            }
            if (name[k]=="rewrite" || (name[k]=="return" && (first[k] ~ /^30[1278]$/ || first[k] ~ /^https?:/))) redirects[server[j]]++
            if (name[k] ~ /^(more_set_headers|more_clear_headers|add_header_inherit|js_header_filter|header_filter_by_lua.*)$/)
                header_extra=header_extra (header_extra==""?"":", ") at[k] " " name[k]
            if (name[k]=="ssl_reject_handshake" && first[k]=="on") tls_unknown=1
            if (tolower(val[k]) ~ /x[-_]forwarded[-_](proto|ssl|scheme)|front[-_]end[-_]https/ ||
                name[k]=="real_ip_header" || (name[k]=="listen" && args[k] ~ /(^| )proxy_protocol( |$)/)) {
                hint[k]=1
                if (server[j] || j==http) frontend=1
            }
        }
    }
    if (depth!=d) fail()
    busy[f]=0
}
function source_of(b,key) {
    while (b && !field[b,key]) b=parent[b]
    return b
}
function effective(b,key) { return field[source_of(b,key),key] }
function clean(v) {
    gsub(/[[:cntrl:]]/," ",v)
    return v
}
function describe(b,    s,v) {
    s=server[b]; v=val[field[s,"server_name"]]
    return "server " (v==""?"(이름 미지정)":clean(v)) " [" at[origin[s]] "]" route[b]
}
function detail(b,k,key,v) {
    print "- " describe(b) " / " (k?at[k]:at[origin[b]] " 기본값") " " key " " clean(v)
}
function record(kind,v) {
    if (v=="" || v ~ /[[:cntrl:]]/) fail()
    print kind "\t" v
}
function inspect_header(b,    t,i,k,h,v) {
    t=source_of(b,"add_header")
    for (i=1;i<=size[t];i++) {
        k=entry[t,i]
        if (name[k]!="add_header") continue
        h=tolower(first[k]); v=args[k]; sub(/ always$/,"",v)
        if (h !~ /^(server|via|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-runtime-version|x-generator)$/ && v !~ /\$nginx_version/) continue
        detail(b,k,"add_header",first[k] " " (v ~ /\$nginx_version/?"$nginx_version":(match(v,/[0-9]+(\.[0-9]+)+/)?substr(v,RSTART,RLENGTH):"(버전 미확정)")))
        if (v ~ /\$nginx_version/ || v ~ /[0-9]+\.[0-9]+/) bad++
        else if (v ~ /\$/) unknown++
    }
    t=source_of(b,"proxy_pass_header")
    for (i=1;i<=size[t];i++) {
        k=entry[t,i]
        if (name[k]=="proxy_pass_header" && tolower(first[k]) ~ /^(server|via|x-powered-by|x-.*version)$/) {
            detail(b,k,name[k],first[k]); unknown++
        }
    }
}
# Headers of the server behind are passed on unless a line hides them.
function backend_headers(    b,i,j,k,t,hide,hidden,places,programs) {
    for (b=1;b<=nodes;b++) for (i=1;server[b] && (gateway[b] || generated[b]) && i<=size[b];i++) {
        k=entry[b,i]
        if (name[k]=="js_content") programs=programs (programs==""?"":", ") at[k] route[b]
        if (name[k] !~ /^(proxy|fastcgi|grpc|scgi|uwsgi|cgi)_pass$/) continue
        hide=name[k]; sub(/pass$/,"hide_header",hide); t=source_of(b,hide); hidden=0
        for (j=1;j<=size[t];j++) if (name[entry[t,j]]==hide && tolower(first[entry[t,j]])=="x-powered-by") hidden=1
        if (!hidden) places=places (places==""?"":", ") at[k] route[b]
    }
    if (places!="") print "- 뒷단 서버가 보낸 헤더(X-Powered-By 등)는 확인하지 않음: " places
    if (programs!="") print "- njs 프로그램(js_content)이 보낸 헤더는 확인하지 않음: " programs
}
# An "if" block that sets nothing for this item keeps the value above it. Only a
# safe value settles it, because a covered server value is not judged elsewhere.
function inherits_safe(b,v,    was_bad,was_unknown,safe) {
    # These directives are not allowed inside limit_except, so the value above it still applies.
    if ((block[b]!="if" && block[b]!="limit_except") || scope !~ /^(autoindex|ssi|dav_methods|disable_symlinks|server_tokens)$/) return 0
    if (field[b,scope] || gateway[b] || v!=(scope=="disable_symlinks"?"on":"off")) return 0
    if (scope!="server_tokens") return 1
    if (generated[b]) return 0
    was_bad=bad; was_unknown=unknown
    inspect_header(b)
    safe=(bad==was_bad && unknown==was_unknown)
    bad=was_bad; unknown=was_unknown
    return safe
}
function errors(b,    t,i,k,j,p,a,m,found) {
    t=source_of(b,"error_page")
    for (i=1;i<=size[t];i++) {
        k=entry[t,i]; if (name[k]!="error_page") continue
        detail(b,k,name[k],val[k])
        m=split(val[k],a," ")
        for (j=1;j<m;j++) if (a[j] ~ /^[0-9][0-9][0-9]$/) codes[b,a[j]]=1
        if (a[m] ~ /\$/) unknown++
        found++
    }
    if (!found) { detail(b,"","error_page","지정 없음"); missing++ }
    else defined++
    if (found) for (p in required) if (!codes[b,required[p]]) unknown++
    if (gateway[b] && val[effective(b,"proxy_intercept_errors")]!="on") unknown++
}
function tls_references(b,    i,k,j,owner,key,keys) {
    split("ssl_protocols ssl_prefer_server_ciphers ssl_ciphers ssl_certificate ssl_certificate_key",keys," ")
    for (i=1;i<=5;i++) {
        key=keys[i]; owner=source_of(b,key)
        if (!owner) {
            print "- 참고 " describe(b) " " key ": 명시 설정 없음"
        } else if (i<=3) {
            k=field[owner,key]
            print "- 참고 " describe(b) " " key ": " clean(val[k]) " (" at[k] ")"
        } else {
            for (j=1;j<=size[owner];j++) {
                k=entry[owner,j]
                if (name[k]==key) print "- 참고 " describe(b) " " key " 참조: " clean(val[k]) " (" at[k] ")"
            }
        }
    }
}
function upload_references(    b,k,total) {
    for (b=1;b<=nodes;b++) if (!shadow[b] && server[b] && block[b]=="location" &&
            val[origin[b]] ~ /^(= |\^~ )?\/uploads?\/?$/) {
        total++
        k=field[b,"alias"]
        print "- 참고 WEB-17 " describe(b) " alias: " (k ? clean(val[k]) " (" at[k] ")" : "없음")
        k=effective(b,"autoindex")
        print "- 참고 WEB-04 " describe(b) " autoindex: " (k ? clean(val[k]) " (" at[k] ")" : "명시 설정 없음")
    }
    if (!total) print "- 참고 업로드 location: " (servers ? "없음" : "확인 불가")
}
# :: may replace one or more zero groups. Avoid interval regexps on older awk.
function ipv6_loopback(addr,    compressed,parts,n,i) {
    if (addr !~ /^\[[0:]*1\]$/ || addr ~ /:::/) return 0
    addr=substr(addr,2,length(addr)-2)
    if (addr ~ /^:[^:]/) return 0
    compressed=gsub(/::/,":",addr)
    if (compressed>1) return 0
    sub(/^:/,"",addr)
    n=split(addr,parts,":")
    if (compressed ? n>=8 : n!=8) return 0
    for (i=1;i<=n;i++) if (length(parts[i])>4) return 0
    return 1
}
function loopback_listen(addr,    octets,i) {
    if (match(addr,/:[0-9]+$/)) {
        i=substr(addr,RSTART+1)+0
        if (i<1 || i>65535) return 0
        addr=substr(addr,1,RSTART-1)
    }
    if (ipv6_loopback(addr)) return 1
    if (addr !~ /^127[.][0-9]+[.][0-9]+[.][0-9]+$/) return 0
    split(addr,octets,/[.]/)
    for (i=2;i<=4;i++) if (length(octets[i])>3 || octets[i]+0>255) return 0
    return 1
}
function transport(b,    i,k,j,a,v,full,has_http,has_tls,local_listens,nonlocal) {
    has_tls=tls[b] || val[effective(b,"ssl")]=="on"
    has_http=plain[b] || (!tls[b] && !has_tls)
    for (i=1;i<=size[b];i++) {
        k=entry[b,i]
        if (name[k]=="listen") {
            detail(b,k,"listen",val[k])
            if (scope=="redirect") {
                if (!loopback_listen(first[k])) nonlocal=external=1
                else local_listens=local_listens (local_listens?", ":"") first[k]
            }
            if (first[k] !~ /^127\.[0-9]+\.[0-9]+\.[0-9]+(:[0-9]+)?$/ && first[k] !~ /^\[::1\](:[0-9]+)?$/) external=1
        }
    }
    if (!field[b,"listen"]) { external=1; detail(b,"","listen","HTTP") }
    if (has_tls) secure++
    if (!has_http) return
    http_count++
    k=field[b,"return"]
    if (!k && children[b]==1 && covered[b]) k=field[child[b],"return"]
    if (k && first[k] ~ /^30[1278]$/ && args[k] ~ /^https:\/\/[^\/ ]+/ && !conditional[b] && redirects[b]==1) full=1
    if (full) moved++
    else if (conditional[b] || redirects[b] || forwarded[b]) mixed++
    else if (!nonlocal && local_listens!="") {
        mixed++
        record("loopback_http",local_listens)
        print "- " describe(b) " / 루프백 전용 수신 주소: " local_listens
    } else unredirected++
    if (!has_tls && !full) no_tls++
}
function inspect(b,    k,v,t,i,key,skip,x,s,j,cond) {
    s=server[b]; if (!s) return
    if (scope=="upload_notes") return
    cond=uncertain[b]
    if (scope=="plain_hosts" || scope=="hosts") {
        if (s==b && (scope=="hosts" || plain[s] || !tls[s])) candidates++
        return
    }
    if (scope=="http_tls" || scope=="redirect") {
        if (s==b) transport(b)
        for (i=1;i<=size[b];i++) {
            k=entry[b,i]
            if (name[k] ~ /^(return|rewrite)$/)
                detail(b,k,name[k],name[k]=="return" && args[k] !~ /^https?:\/\//?first[k]:val[k])
        }
        return
    }
    if (scope ~ /^(proxy_pass|cgi_gateway|alias|mapping)$/) {
        for (i=1;i<=size[b];i++) {
            k=entry[b,i]; key=name[k]
            if ((scope=="proxy_pass" && key ~ /^(grpc|proxy)_pass$/) ||
                (scope=="alias" && key=="alias") ||
                (scope ~ /^(cgi_gateway|mapping)$/ && key ~ /^(fastcgi|uwsgi|scgi|cgi)_pass$/) ||
                (scope=="mapping" && key ~ /^(perl|content_by_lua_file|js_content|fastcgi_index)$/)) {
                detail(b,k,key,first[k]); candidates++
            }
        }
        return
    }
    if (covered[b] && scope ~ /^(disable_symlinks|client_max_body_size|password|server_tokens|errors)$/) return
    # Skip only values already inspected on the enclosing location.
    if (block[b]=="limit_except" && block[parent[b]]=="location" && !covered[parent[b]] &&
        !gateway[b] && !generated[b] && !uncertain[parent[b]]) {
        if (scope=="document_paths" && !field[b,"path"]) return
        if (scope=="errors" && !field[b,"error_page"]) return
        if (scope=="password" && !field[b,"auth_basic"] && !field[b,"auth_basic_user_file"]) return
    }
    if (scope=="auth_basic" || scope=="password") {
        k=effective(b,"auth_basic"); v=(k?val[k]:"off")
        if (scope=="auth_basic") detail(b,k,"auth_basic",v=="off"?"off":"활성")
        t=effective(b,"auth_basic_user_file")
        if (v=="off") return
        if (scope=="password") detail(b,k,"auth_basic","활성")
        detail(b,t,"auth_basic_user_file",t?val[t]:"미지정")
        if (!t || val[t] ~ /\$/ || v ~ /\$/ || cond) unknown++
        else if (scope=="password") record("file",val[t] ~ /^\//?val[t]:base val[t])
        candidates++
        return
    }
    if (scope=="document_paths") {
        if (covered[b] || field[s,"return"] || field[b,"return"] || gateway[b]) return
        k=effective(b,"path"); v=k?val[k]:"html"
        detail(b,k,k?name[k]:"root",v)
        if (cond) unknown++
        else record(k?name[k]:"implicit",v)
        return
    }
    if (scope=="errors") { if (cond) unknown++; errors(b); return }
    k=effective(b,scope); v=k?val[k]:defaults[scope]
    if (tolower(v)=="off" || tolower(v)=="on") v=tolower(v)
    detail(b,k,scope,v)
    if (cond) { if (!inherits_safe(b,v)) unknown++; return }
    if (scope=="disable_symlinks") {
        if (field[b,"alias"]) { t=field[b,"alias"]; detail(b,t,"alias",val[t]); unknown++ }
        if (v=="off" || v ~ /^if_not_owner/) bad++
        else if (v!="on") unknown++
    } else if (scope=="server_tokens") {
        if (v=="on" || v=="build") bad++
        else if (v!="off") unknown++
        inspect_header(b)
    } else if (scope=="client_max_body_size") {
        if (v ~ /^0+[kKmMgG]?$/ || v=="-1") bad++
        else if (v !~ /^[0-9]+[kKmMgG]?$/) unknown++
    } else {
        if (covered[b]) return
        if (v=="on" || (scope=="dav_methods" && toupper(v) ~ /^(PUT|DELETE|COPY|MOVE|MKCOL)( |$)/)) bad++
        else if (v!="off") unknown++
        if (gateway[b]) unknown++
    }
}
function report(    b,p,k,i,key,v) {
    defaults["client_max_body_size"]="1m"; defaults["server_tokens"]="on"
    defaults["disable_symlinks"]=defaults["autoindex"]=defaults["dav_methods"]=defaults["ssi"]="off"
    split(required_list,required," ")
    for (b=1;b<=nodes;b++) {
        if (shadow[b]) continue
        p=parent[b]; route[b]=route[p]
        if (block[b]=="location") {
            route[b]=route[b] " location " clean(val[origin[b]])
            children[p]++; child[p]=b
        } else if (block[b]=="if" || block[b]=="limit_except") {
            route[b]=route[b] " " block[b] " (조건부)"
            uncertain[b]=1
        }
        if (uncertain[p]) uncertain[b]=1
        if (gateway[b]) forwarded[server[b]]=1
    }
    if (scope=="http_tls" || scope=="redirect") {
        for (b=1;b<=nodes;b++) {
            if (!server[b] && b!=http) continue
            for (i=1;i<=size[b];i++) {
                k=entry[b,i]
                if (!hint[k] || name[k]=="listen") continue
                v=tolower(val[k])
                if (match(v,/x[-_]forwarded[-_](proto|ssl|scheme)|front[-_]end[-_]https/)) v=substr(val[k],RSTART,RLENGTH)
                else v=first[k]
                print "- " (server[b]?describe(b):"http") " / " at[k] " " name[k] " " clean(v)
            }
        }
    }
    if (scope=="logs") {
        for (b=0;b<=nodes;b++) {
            if (b && b!=http && !server[b]) continue
            for (i=1;i<=size[b];i++) {
                k=entry[b,i]
                if (name[k] !~ /^(access|error)_log$/) continue
                v=first[k]
                print "- " at[k] " " (server[b]?describe(b):"전역") " " name[k] " " clean(val[k])
                if (v ~ /^syslog:/) v="syslog:"
                record(name[k],v)
            }
        }
    } else for (b=1;b<=nodes;b++) inspect(b)
    if (scope=="document_paths") for (i=1;i<=index_count;i++) {
        if (index_name[i] ~ /[[:cntrl:]]/) unknown++
        else if (index_name[i]!="") record("index",index_name[i])
    }
    if (!servers) { print "- HTTP server 블록: 확인 불가 (점검 대상 미식별)"; unknown++ }
    if (scope=="http_tls") {
        if (other || tls_unknown || (!secure && (frontend || !external))) { unknown++; print "- TLS 적용 범위: 앞단 또는 다른 리스너 확인 필요" }
        else if (!secure && servers) bad++
        else if (no_tls) unknown++
    }
    if (scope=="redirect") {
        if (!http_count || mixed) unknown++
        if (unredirected) {
            if (frontend || !external) { unknown++; print "- 앞단 TLS 종료 여부: 전달 설정 또는 루프백 리스너 확인 필요" }
            else bad++
        }
    }
    if (scope=="errors" && !defined && missing && !unknown) bad++
    if (missing) unknown++
    if (scope=="server_tokens" && header_extra!="") { print "- 응답 헤더를 바꿀 수 있는 설정: " header_extra; unknown++ }
    if (scope=="server_tokens") backend_headers()
    if (scope=="auth_basic" || (candidates && scope!="password")) unknown++
    if (scope=="client_max_body_size" || (scope=="password" && !candidates)) unknown++
    # Count service hosts in the same dump used to judge the response.
    if (scope=="server_tokens" || scope=="errors" || scope=="redirect") candidates=servers
    print "result\t" (bad?"VULNERABLE":(unknown?"MANUAL":"GOOD")) "\t" candidates+0 "\t" bad+0
}
NR==1 && scope=="includes" { file="input"; files=1 }
scope!="includes" && !quote && !in_word && /^# configuration file .*:$/ {
    if (n) fail()
    file=substr($0,22,length($0)-22)
    if (file=="" || known[file] || file ~ /[[:cntrl:]]/) fail()
    known[file]=1; list[++files]=file; lineno=0
    if (files==1) { base=file; sub(/[^\/]+$/,"",base) }
    next
}
{
    if (!files) fail()
    lineno++
    line=$0 "\n"
    for (i=1;i<=length(line);i++) {
        c=substr(line,i,1)
        if (!start && c !~ /[[:space:]]/ && c!="#") start=lineno
        if (escaped) { word=word c; escaped=0; continue }
        if (c=="\\") { word=word c; in_word=1; escaped=1; continue }
        if (quote) {
            if (c==quote) quote=""
            else word=word c
        } else if (c=="\"" || c==sprintf("%c",39)) { in_word=1; quote=c }
        else if (c=="#" && !in_word) break
        else if (c=="$" && substr(line,i+1,1)=="{") {
            rest=substr(line,i)
            if (!match(rest,/^\$\{[A-Za-z0-9_]+\}/)) fail()
            word=word substr(rest,1,RLENGTH); in_word=1; i+=RLENGTH-1
        } else if (c ~ /[[:space:]]/) add_word()
        else if (c ~ /[;{}]/) statement(c)
        else { in_word=1; word=word c }
    }
}
END {
    if (failed || !files || in_word || n || quote || escaped) exit 1
    if (scope=="includes") {
        for (i=1;i<=count[file];i++) {
            k=file SUBSEP i
            if (name[k]=="include") record("include",val[k])
        }
        exit
    }
    if (scope=="tls_notes") { tls_notes_only=1; scope="http_tls" }
    expand(list[1])
    for (i=1;i<=files;i++) if (!seen[list[i]]) fail()
    report()
    if (tls_notes_only) {
        for (i=1;i<=nodes;i++) if (server[i]==i && (tls[i] || val[effective(i,"ssl")]=="on")) tls_references(i)
    }
    if (scope=="upload_notes") upload_references()
}
