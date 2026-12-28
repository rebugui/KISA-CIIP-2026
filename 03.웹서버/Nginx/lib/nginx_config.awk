# Tokenize nginx -T output, including quoted and multi-line statements.
function fail() { failed=1; exit 1 }
function add_word() {
    if (in_word) words[++n]=word
    in_word=0; word=""
}
# Server names or log targets, for existence checks outside the inspected scope.
function listing(boundary,    name,i,tls) {
    name=words[1]
    if (boundary=="}") {
        if (n || depth<=0) fail()
        if (depth==host_depth) {
            # Unnamed, "_" and "localhost" servers are separate targets too.
            if (scope=="hosts" || !listens || plain) {
                # Each unnamed HTTP server is its own target; "hosts" merges an HTTP and TLS pair.
                if (host=="" || host=="_") host=(scope=="plain_hosts" ? "_" (++unnamed) : "_")
                found[host]=1
            }
            host_depth=0
        }
        delete block[depth--]
    } else if (boundary=="{") {
        block[++depth]=name
        if (name=="server" && (depth==1 || (depth==2 && block[1]=="http"))) {
            host_depth=depth; host=""; listens=plain=0
        }
    } else if (scope=="logs") {
        if ((name=="access_log" || name=="error_log") && block[1]!="stream" && block[1]!="mail") found[words[2]]=1
    } else if (host_depth && depth==host_depth) {
        if (name=="server_name" && host=="") host=tolower(words[2])
        if (name=="listen") {
            listens=1; tls=0
            for (i=3;i<=n;i++) if (words[i] ~ /^(ssl|quic)$/) tls=1
            if (!tls) plain=1
        }
    }
}
function statement(boundary,    name,value,i,key,active) {
    add_word()
    name=words[1]; value=tolower(words[2])
    if (scope=="hosts" || scope=="plain_hosts" || scope=="logs") {
        listing(boundary)
        for (i=1;i<=n;i++) delete words[i]
        n=0
        return
    }
    if (scope=="document_paths" || scope=="document_roots") {
        if (boundary==";" && name=="root" && block[1]!="http" && block[1]!="server") top_root=1
        # A root outside any block can be inherited through an http-level include.
        if (boundary==";" && name=="root" && !depth) bare_root=1
        if (boundary==";" && name=="include") {
            if (block[depth]=="http") http_include=1
            server_include=1
        }
        # A server-level return or a "location /" handler leaves no path to the default root.
        if (boundary=="{" && name=="location" && n==2 && words[2]=="/" && block[depth]=="server") slash=depth+1
        if (boundary=="}" && slash && depth==slash) slash=0
        if (boundary==";" && ((name=="return" && block[depth]=="server") ||
            (slash && depth==slash && name ~ /^(return|root|alias|proxy_pass|fastcgi_pass|scgi_pass|uwsgi_pass|grpc_pass)$/))) server_closed=1
        # Only a root directly in the server covers "/"; "implicit html" handles the other case.
        if (boundary==";" && name=="root" && block[depth]=="server") own_root=1
        if (boundary=="}" && block[depth]=="server" && block[1]!="stream" && block[1]!="mail" &&
            !own_root && !server_closed && !(server_files && !server_root)) bare_server=1
        if (boundary=="{" && name=="server") { server_root=server_files=server_include=server_closed=own_root=0 }
        else if (boundary=="}" && block[depth]=="server" && server_files && !server_root) {
            if (server_include) included_implicit=1; else plain_implicit=1
        }
        else if (boundary==";" && name=="root") { if (block[depth]=="http") http_root=1; else server_root=1 }
        else if (boundary==";" && (name=="index" || name=="try_files") && block[depth]!="http") server_files=1
    }
    if (boundary=="}") {
        if (n || depth<=0) fail()
        if (scope=="autoindex" && depth==2 && block[1]=="http" && block[2]=="server") {
            listing_servers[listing_local]++
            listing_local=""
        }
        if (depth==2 && block[1]=="http" && block[2]=="server") {
            servers++
            if (server_off) servers_off++
        }
        if (scope=="http_tls" && tls_server_depth && depth==tls_server_depth) {
            tls_servers++
            # A plain server that only redirects every request to HTTPS serves no content.
            if (!server_tls && !((server_redirect || root_redirect) && !other_content)) servers_without_tls++
            tls_server_depth=0
        }
        delete block[depth--]
    } else if (boundary=="{") {
        if (!n) fail()
        block[++depth]=name
        if (depth==1 && name=="http") http=1
        # nginx -T prints included server blocks as separate top-level files.
        if (name=="server" && depth==2 && block[1]=="http") direct_http_server=1
        if (name=="server" && depth==1) included_server=1
        if (name=="server" && depth==2 && block[1]=="http") server_off=0
        if (scope=="http_tls" && name=="server" && (depth==1 || (depth==2 && block[1]=="http"))) {
            tls_server_depth=depth
            server_tls=0; server_redirect=0; root_redirect=0; other_content=0
        } else if (tls_server_depth && !(n==2 && name=="location" && words[2]=="/" && depth==tls_server_depth+1)) other_content=1
        if (name=="stream" || name=="mail") ambiguous=1
    } else {
        if (!n) fail()
        if (name=="include") {
            has_include=1
            if (block[1]=="stream" || block[1]=="mail") stream_include=1
        }
        # Inline stream/mail directives do not configure the HTTP service.
        if (scope!="http_tls" && (block[1]=="stream" || block[1]=="mail")) {
            for (i=1;i<=n;i++) delete words[i]
            n=0
            return
        }
        if (tls_server_depth) {
            if (name=="return" && n==3 && words[2] ~ /^30[1278]$/ && words[3] ~ /^https:\/\//) {
                if (depth==tls_server_depth) server_redirect=1; else root_redirect=1
            } else if (name !~ /^(listen|server_name|access_log|error_log|server_tokens)$/) other_content=1
        }
        if (scope=="autoindex" && name=="include") listing_include=1
        if (scope=="disable_symlinks" && name=="alias") alias_seen=1
        if (name ~ /^(fastcgi_pass|scgi_pass|uwsgi_pass|cgi_pass|proxy_pass|grpc_pass)$/) backends++
        if (scope=="document_paths" || scope=="document_roots") {
            if (name=="root" || (scope=="document_paths" && name=="alias")) {
                if (n!=2 || words[2] ~ /[[:cntrl:]]/) fail()
                key=(scope=="document_paths" ? name "\t" : "") words[2]
                paths[key]=1
            }
        } else if (scope=="http_tls") {
            active=(name=="ssl" && n==2 && value=="on")
            if (name=="listen") for (i=3;i<=n;i++) if (words[i] ~ /^(ssl|quic)$/) active=1
            if (active) {
                enabled++
                if (tls_server_depth && depth==tls_server_depth) server_tls=1
                else ambiguous=1
            }
            if (name=="ssl_reject_handshake" && value=="on") ambiguous=1
        } else if (scope=="auth_basic") {
            if (name=="auth_basic") { if (n==2 && words[2]=="off") disabled++; else enabled++ }
            if (name=="auth_basic_user_file") partial++
        } else if (name==scope || (scope=="proxy_pass" && name=="grpc_pass") || (scope=="cgi_gateway" && name ~ /^(fastcgi_pass|scgi_pass|uwsgi_pass|cgi_pass)$/)) {
            if (scope=="disable_symlinks") {
                if ((n==2 && words[2]=="off") || words[2]=="if_not_owner") enabled++
                else if (n==2 && words[2]=="on") { disabled++; if (depth==1 && block[1]=="http") global_on=1 }
                else partial++
            } else if (scope=="client_max_body_size") {
                if (n!=2 || value !~ /^[0-9]+[kmg]?$/) fail()
                if (value ~ /^0+[kmg]?$/) disabled++; else enabled++
            } else if (scope=="proxy_pass" || scope=="alias" || scope=="cgi_gateway") {
                if (n!=2) fail()
                enabled++
            } else if (scope=="autoindex") {
                if (n!=2 || value !~ /^(on|off)$/) fail()
                if (value=="on") enabled++; else disabled++
                if (depth==1 && block[1]=="http") listing_global=value
                else if (depth==2 && block[1]=="http" && block[2]=="server") listing_local=value
                else listing_other=1
            } else if (n==2 && value=="off") {
                disabled++
                if (depth==2 && block[1]=="http" && block[2]=="server") server_off=1
            }
            else if (scope=="dav_methods") {
                if (n<2) fail()
                for (i=2;i<=n;i++) if (tolower(words[i]) !~ /^(put|delete|mkcol|copy|move)$/) fail()
                enabled++
                if (depth==1 && block[1]=="http") global_enabled++
            } else if (n==2 && value=="on") {
                enabled++
                if (depth==1 && block[1]=="http") global_enabled++
            }
            else fail()
        }
    }
    for (i=1;i<=n;i++) delete words[i]
    n=0
}
NR==1 && $0 !~ /^# configuration file / { fail() }
{
    line=$0 "\n"
    for (i=1;i<=length(line);i++) {
        c=substr(line,i,1)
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
    if (failed || !NR || depth || in_word || n || quote || escaped) exit 1
    if (scope ~ /^(autoindex|cgi_gateway|proxy_pass|disable_symlinks|alias|dav_methods|ssi)$/ &&
        !(http && (direct_http_server || (included_server && !stream_include)))) print "NO_HTTP_SERVER"
    else if (scope=="autoindex" && enabled && disabled) {
        if (listing_include || listing_other || ambiguous) print "LISTING_SCOPE_UNKNOWN"
        else {
            # A server without its own directive inherits the final http setting.
            listing_servers[(listing_global=="on" ? "on" : "off")]+=listing_servers[""]
            print listing_servers["on"]+0, listing_servers["off"]+0, backends+0
        }
    }
    else if ((scope=="dav_methods" || scope=="ssi") && enabled && enabled==global_enabled &&
        !has_include && servers && servers==servers_off) print 0, disabled+0, backends+0
    else if (scope=="hosts" || scope=="plain_hosts" || scope=="logs") { for (key in found) print key }
    else if (scope=="document_paths" || scope=="document_roots") {
        for (key in paths) print key
        if (scope=="document_paths" && bare_server && !http_root) print "unresolved\tserver"
        # A server that serves files without any root uses the compiled default.
        if ((plain_implicit || included_implicit) && !http_root) {
            # A root in an included file may belong to a server that includes files.
            inherited=(bare_root && http_include)
            if ((plain_implicit && !inherited) || (included_implicit && !top_root))
                print (scope=="document_paths" ? "implicit\t" : "") "html"
            if (scope=="document_paths" && ((included_implicit && top_root) || (plain_implicit && inherited)))
                print "unresolved\tinclude"
        }
    }
    else if (scope=="http_tls") print enabled+0, (!http || !tls_servers || (enabled && (ambiguous || servers_without_tls))) ? 1 : 0
    else if (scope=="disable_symlinks") {
        verdict="MANUAL"
        if (http && !(partial && !enabled)) {
            if ((enabled && (global_on || !disabled)) || !(enabled || disabled || partial)) verdict="VULNERABLE"
            else if (global_on && !(enabled || partial || alias_seen)) verdict="GOOD"
        }
        print verdict, enabled+0, disabled+0, partial+0
    } else if (scope=="auth_basic") print enabled+0, disabled+0, partial+0
    else if (scope ~ /^(ssi|autoindex|dav_methods)$/) print enabled+0, disabled+0, backends+0
    else print enabled+0, disabled+0
}
