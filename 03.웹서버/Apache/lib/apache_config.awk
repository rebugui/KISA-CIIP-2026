# Read the output of "httpd -t -D DUMP_INCLUDES", parse the listed files in the
# order Apache reads them, and print facts for one item. Nothing is executed.
#
# Operands (name=value): scope, modules (" a_module b_module "), defines
# (" NAME NAME "), root (ServerRoot), version (such as 2.4), required (codes).
# CIIP_APACHE_ACCESS_FILES lists the .htaccess files to read, one per line.
#
# Output: "result<TAB>GOOD|VULNERABLE|MANUAL", "- ..." evidence lines, and
# "path<TAB>kind<TAB>value" rows for the caller to inspect.

function trim(text) { sub(/^[ \t\r]+/, "", text); sub(/[ \t\r]+$/, "", text); return text }
function printable(text) { gsub(/[\001-\037\177]/, "?", text); return text }
function note(text) { if (!(text in noted)) { noted[text]=1; notes[++note_count]=printable(text) } }
function unknown(text) { incomplete=1; if (text != "") note("- 확인하지 못한 범위: " text) }
function row_path(kind, value) { if (!((kind SUBSEP value) in listed)) { listed[kind SUBSEP value]=1; print "path\t" kind "\t" printable(value) } }

# ${NAME} comes from Define or -D. Other names stay as written.
function resolve(text,    out, name) {
    out=""
    while (match(text, /\$\{[^}]*\}/)) {
        name=substr(text, RSTART+2, RLENGTH-3)
        out=out substr(text, 1, RSTART-1) (name in define ? define[name] : substr(text, RSTART, RLENGTH))
        text=substr(text, RSTART+RLENGTH)
    }
    return out text
}

# Split like ap_getword_conf: quotes group words and a backslash keeps a quote.
function split_words(text, out,    count, quote, word, i, char, size) {
    split("", out); count=0; text=trim(text)
    while (text != "") {
        quote=substr(text, 1, 1); word=""
        if (quote == "\"" || quote == "\047") {
            size=length(text)
            for (i=2; i<=size; i++) {
                char=substr(text, i, 1)
                if (char == "\\" && substr(text, i+1, 1) == quote) { word=word quote; i++; continue }
                if (char == quote) break
                word=word char
            }
            text=substr(text, i+1)
        } else {
            match(text, /^[^ \t]+/)
            word=substr(text, 1, RLENGTH); text=substr(text, RLENGTH+1)
        }
        out[++count]=word; sub(/^[ \t]+/, "", text)
    }
    return count
}

function absolute(path) {
    if (path ~ /^\// || path ~ /^\$\{/) return path
    return (root == "" ? "${ServerRoot}" : root) "/" path
}
function no_slash(path) { while (length(path) > 1 && path ~ /\/$/) sub(/\/$/, "", path); return path }
function under(path, top) { return top == "/" || path == top || index(path, top "/") == 1 }

# Shell pattern to a regular expression; * and ? do not cross a slash.
function glob(text,    out, i, char, size) {
    out="^"; size=length(text)
    for (i=1; i<=size; i++) {
        char=substr(text, i, 1)
        if (char == "*") out=out "[^/]*"
        else if (char == "?") out=out "[^/]"
        else if (char == "[" && index(substr(text, i), "]")) {
            out=out substr(text, i, index(substr(text, i), "]")); i+=index(substr(text, i), "]")-1
        } else if (char ~ /[.+()|^$\\{}\[]/) out=out "[" (char == "^" || char == "\\" ? "\\" : "") char "]"
        else out=out char
    }
    return out
}

function load_file(path,    count, line, state) {
    if (path in loaded) return loaded[path]
    count=0
    while ((state=(getline line < path)) > 0) source[path, ++count]=line
    close(path)
    return loaded[path]=(state < 0 ? -1 : count)
}

function module_state(name) {
    if (name ~ /_module$/) return index(modules, " " name " ") ? 1 : 0
    if (name == "core.c" || name == "http_core.c" || name == "mod_so.c") return 1
    if (name ~ /^mod_.*[.]c$/) {
        sub(/^mod_/, "", name); sub(/[.]c$/, "", name)
        return index(modules, " " name "_module ") ? 1 : 0
    }
    if (name ~ /^(prefork|worker|event)[.]c$/) {
        sub(/[.]c$/, "", name)
        return index(modules, " mpm_" name "_module ") ? 1 : 0
    }
    return 2
}
function version_number(text,    part) { split(text, part, "."); return part[1]*1000000+part[2]*1000+part[3] }
function version_state(op, wanted,    have, need) {
    if (full_version == "" || wanted !~ /^[0-9]+([.][0-9]+)*$/) return 2
    have=version_number(full_version); need=version_number(wanted)
    if (op == "=" || op == "==") return have == need
    if (op == ">") return have > need
    if (op == ">=") return have >= need
    if (op == "<") return have < need
    if (op == "<=") return have <= need
    return 2
}
# 1: applies, 0: does not apply, 2: cannot be decided from the files.
function merged(    i, value) {
    value=1
    for (i=1; i<=depth; i++) {
        if (active[i] == 0) return 0
        if (active[i] == 2) value=2
    }
    return value
}

function new_section(type, argument, file, line, conditional) {
    sections++
    stype[sections]=type; sname[sections]=current_name; sarg[sections]=argument; sfile[sections]=file; sline[sections]=line
    scond[sections]=conditional; sparent[sections]=section[depth]; shost[sections]=host[depth]
    return sections
}

function include_children(node, value, optional,    pattern, wild, child, path, previous, matched) {
    wild=(value ~ /[*?\[]/)
    if (value ~ /\$\{/) { unknown("변수를 풀지 못한 Include " value); return }
    if (value ~ /^\//) pattern=glob(no_slash(value))
    else if (root != "") pattern=glob(no_slash(root) "/" no_slash(value))
    else { pattern=glob("/" no_slash(value)); sub(/^\^/, "", pattern) }
    previous=""; matched=0
    while (next_child[node] <= child_count[node]) {
        child=child_of[node, next_child[node]]; path=node_path[child]
        if (path !~ (pattern "(/.*)?$")) break
        # A pattern lists each file once, in order. A repeated name belongs to the next Include.
        if (previous != "" && path <= previous) break
        next_child[node]++; matched++; previous=path
        walk(child)
        if (!wild && path ~ (pattern "$")) break
    }
    if (!matched && !optional && !wild) unknown("Include " value " (읽은 파일 목록과 연결하지 못함)")
}

function add_row(directive, conditional, count,    i) {
    rows++
    rd[rows]=directive; ro[rows]=current_name; rf[rows]=current_file; rl[rows]=current_line; rc[rows]=conditional
    rs[rows]=section[depth]; rh[rows]=host[depth]; rn[rows]=count; method_only[rows]=methods[depth]; rw[rows]=conditions[depth]
    for (i=1; i<=count; i++) ra[rows, i]=word[i]
    row_of[section[depth], ++row_count[section[depth]]]=rows
}

function open_section(line,    name, rest, count, state, negative) {
    sub(/^</, "", line); sub(/>[ \t]*$/, "", line)
    name=line; sub(/[ \t].*/, "", name); current_name=name; name=tolower(name)
    rest=line; sub(/^[^ \t]+[ \t]*/, "", rest); rest=resolve(rest)
    state=merged(); depth++
    section[depth]=section[depth-1]; host[depth]=host[depth-1]; active[depth]=1
    # Rules inside Limit and LimitExcept apply to some methods only.
    methods[depth]=(name ~ /^limit(except)?$/ ? 1 : methods[depth-1])
    conditions[depth]=conditions[depth-1] (name ~ /^(else)?if$/ ? " " rest : "")
    if (state == 0) return
    count=split_words(rest, word)
    if (name == "ifmodule") {
        negative=(rest ~ /^!/); sub(/^![ \t]*/, "", rest)
        active[depth]=module_state(trim(rest))
        if (negative && active[depth] != 2) active[depth]=1-active[depth]
    } else if (name == "ifdefine") {
        negative=(rest ~ /^!/); sub(/^![ \t]*/, "", rest)
        active[depth]=(trim(rest) in define) ? 1 : 0
        if (negative) active[depth]=1-active[depth]
    } else if (name == "ifversion") {
        negative=(word[1] ~ /^!/); sub(/^!/, "", word[1])
        active[depth]=(count == 1 ? version_state("=", word[1]) : version_state(word[1], word[2]))
        if (negative && active[depth] != 2) active[depth]=1-active[depth]
    } else if (name == "macro") active[depth]=0
    else if (name ~ /^(if|elseif|else|iffile|ifdirective|ifsection|perl|lua)/) active[depth]=2
    else if (name == "virtualhost") {
        hosts++; host_line[hosts]=current_line; host_file[hosts]=current_file; host_cond[hosts]=(state == 2)
        host_addresses[hosts]=count
        for (negative=1; negative<=count; negative++) host_address[hosts, negative]=word[negative]
        host_text[hosts]=rest
        host[depth]=hosts
        section[depth]=new_section("host", rest, current_file, current_line, state == 2)
        host_section[hosts]=section[depth]
    } else if (name ~ /^(directory|directorymatch|location|locationmatch|files|filesmatch|proxy|proxymatch)$/) {
        if (word[1] == "~") { name=name "match"; word[1]=word[2]; count-- }
        if (name == "directory") word[1]=absolute(word[1])
        if (name == "directory" || name == "location") {
            word[1]=no_slash(word[1])
            if (word[1] ~ /[*?\[]/ || word[1] ~ /\$\{/) name=name "glob"
        }
        section[depth]=new_section(name, word[1], current_file, current_line, state == 2)
    }
}

function entry(node, line,    directive, rest, count, state) {
    line=trim(line)
    if (line == "" || line ~ /^#/) return
    if (line ~ /^<\//) { if (depth > base_depth[node]) depth--; return }
    if (line ~ /^</) { open_section(line); return }
    state=merged()
    if (state == 0) return
    directive=line; sub(/[ \t].*/, "", directive); current_name=directive; directive=tolower(directive)
    rest=line; sub(/^[^ \t]+[ \t]*/, "", rest); rest=resolve(rest)
    count=split_words(rest, word)
    if (directive == "include" || directive == "includeoptional") {
        include_children(node, word[1], directive == "includeoptional" || state == 2); return
    }
    if (directive == "define") {
        if (state == 2) unknown("조건 안의 Define " word[1])
        else define[word[1]]=(count > 1 ? word[2] : "")
        return
    }
    if (directive == "undefine") { if (state == 1) delete define[word[1]]; return }
    if (directive == "use") { unknown("Use " word[1] " (매크로)"); return }
    if (directive == "serverroot") root=no_slash(word[1])
    add_row(directive, state == 2, count)
}

function walk(node,    path, count, i, line, pending, first, saved_file, saved_line) {
    path=node_path[node]
    if (path in open_files) { unknown(path " (자기 자신을 포함)"); return }
    count=load_file(path)
    if (count < 0) { unknown(path " (읽기 실패)"); return }
    open_files[path]=1; base_depth[node]=depth; pending=""; first=0
    for (i=1; i<=count; i++) {
        if (pending == "") first=i
        line=pending source[path, i]; sub(/\r$/, "", line)
        if (line ~ /(^|[^\\])\\$/) { pending=substr(line, 1, length(line)-1); continue }
        pending=""; current_file=path; current_line=first
        entry(node, line)
    }
    if (pending != "") { current_file=path; current_line=first; entry(node, pending) }
    if (depth != base_depth[node]) { depth=base_depth[node]; unknown(path " (닫히지 않은 구역)") }
    if (next_child[node] <= child_count[node]) unknown(path " (일부 Include 위치)")
    delete open_files[path]
}

# ---- hosts and listeners -------------------------------------------------

function split_address(text) {
    address_ip=text; address_port=""
    if (text ~ /^[0-9]+$/) { address_ip="*"; address_port=text; return }
    if (text ~ /^\[/) {
        address_ip=text; sub(/\].*/, "]", address_ip)
        address_port=text; sub(/^[^\]]*\]:?/, "", address_port)
    } else if (text ~ /:[0-9*]+$/) {
        address_port=text; sub(/.*:/, "", address_port); sub(/:[0-9*]+$/, "", address_ip)
    }
    if (address_port == "*" || address_port == "0") address_port=""
    if (address_ip == "_default_" || address_ip == "0.0.0.0" || address_ip == "[::]" || address_ip == "") address_ip="*"
}
function last_row(name, owner,    i, found) {
    found=0
    for (i=1; i<=rows; i++) if (rd[i] == name && rs[i] == owner) found=i
    return found
}
# The directive of the host, or the one it inherits from the main server.
function host_row(name, h,    found) {
    found=0
    if (h) found=last_row(name, host_section[h])
    return found ? found : last_row(name, 0)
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
# An address wildcard inherits the actual listener. A named host can also
# restrict a wildcard listener to one local address.
function redirect_address(h,listen,ip,    octets,i,addr) {
    if (scope != "redirect") return
    if (ip == "*" || ipv6_loopback(listen_ip[listen])) ip=listen_ip[listen]
    if (listen_port[listen] !~ /^[0-9]+$/ || listen_port[listen]+0<1 || listen_port[listen]+0>65535) {
        nonlocal_host[h]=1; return
    }
    if (!ipv6_loopback(ip)) {
        if (ip !~ /^127[.][0-9]+[.][0-9]+[.][0-9]+$/) { nonlocal_host[h]=1; return }
        split(ip,octets,/[.]/)
        for (i=2;i<=4;i++) if (length(octets[i])>3 || octets[i]+0>255) { nonlocal_host[h]=1; return }
    }
    addr=ip ":" listen_port[listen]
    if (!noted_address[h,addr]++) local_address[h]=local_address[h] (local_address[h]?", ":"") addr
}
function build_hosts(    i, h, k, listen, covered, ports) {
    listeners=0
    for (i=1; i<=rows; i++) if (rd[i] == "listen") {
        split_address(ra[i, 1]); listeners++
        listen_ip[listeners]=address_ip; listen_port[listeners]=address_port
        listen_tls[listeners]=(tolower(ra[i, 2]) == "https"); listen_row[listeners]=i
        if (rc[i]) unknown("조건 안의 Listen " ra[i, 1])
        if (address_ip !~ /^(127[.]|\[::1\]|localhost$)/) public_listener=1
    }
    if (!listeners) unknown("Listen 지시자 없음")
    for (h=1; h<=hosts; h++) {
        i=last_row("servername", host_section[h])
        host_label[h]="VirtualHost " host_text[h] (i ? " (" ra[i, 1] ")" : "")
        for (k=1; k<=host_addresses[h]; k++) {
            split_address(host_address[h, k])
            for (listen=1; listen<=listeners; listen++) {
                if (address_port != "" && address_port != listen_port[listen]) continue
                if (address_ip == "*" || address_ip == listen_ip[listen] ||
                    (scope == "redirect" && ipv6_loopback(address_ip) && ipv6_loopback(listen_ip[listen]))) covered_by[listen]=1
                else if (listen_ip[listen] != "*") continue
                served[h]=1
                redirect_address(h,listen,address_ip)
                if (listen_tls[listen] || listen_port[listen] == "443") host_https_port[h]=1
                else host_http_port[h]=1
            }
        }
        if (!served[h]) note("- 사용하지 않는 호스트: " host_label[h] " (맞는 Listen 없음, " host_file[h] ":" host_line[h] ")")
        if (host_cond[h] && served[h]) unknown("조건 안의 " host_label[h])
    }
    host_label[0]="기본 서버"
    for (listen=1; listen<=listeners; listen++) if (!covered_by[listen]) {
        served[0]=1
        redirect_address(0,listen,"*")
        if (listen_tls[listen] || listen_port[listen] == "443") host_https_port[0]=1
        else host_http_port[0]=1
    }
}

function where(i,    s, text) {
    text=""
    for (s=rs[i]; s; s=sparent[s]) {
        if (stype[s] == "host") text=host_label[shost_of(s)] (text == "" ? "" : " > ") text
        else if (stype[s] == "htaccess") text=text (text == "" ? "" : " ") ".htaccess"
        else text="<" sname[s] " " sarg[s] ">" (text == "" ? "" : " > ") text
    }
    return text == "" ? "전체" : text
}
function shost_of(s) { return host_of_section[s] }
function show(i,    text, k) {
    text=ro[i]
    for (k=1; k<=rn[i]; k++) text=text " " (ra[i, k] ~ /[ \t]/ || ra[i, k] == "" ? "\"" ra[i, k] "\"" : ra[i, k])
    return rf[i] ":" rl[i] " [" where(i) "] " text (rc[i] ? " (조건 안에 있어 적용 여부 확인 필요)" : "")
}

# ---- served locations ----------------------------------------------------

function add_map(h, url, target, i) {
    maps++; map_host[maps]=h; map_url[maps]=no_slash(url); map_dir[maps]=no_slash(target); map_row[maps]=i
}
function build_maps(    h, i, value, s, url) {
    for (h=0; h<=hosts; h++) if (served[h]) {
        i=host_row("documentroot", h)
        docroot[h]=no_slash(i ? absolute(ra[i, 1]) : absolute("htdocs")); docroot_row[h]=i
        if (docroot[h] ~ /\$\{/) unknown("변수를 풀지 못한 문서 루트 " docroot[h])
        add_map(h, "/", docroot[h], i)
        for (i=1; i<=rows; i++) {
            if (rh[i] != 0 && rh[i] != h) continue
            if (rd[i] == "alias" || rd[i] == "scriptalias" || rd[i] == "wsgiscriptalias") {
                if (rn[i] >= 2) { url=ra[i, 1]; value=ra[i, 2] }
                else { s=rs[i]; url=(stype[s] ~ /^location$/ ? sarg[s] : ""); value=ra[i, 1] }
                value=absolute(value)
                if (url == "" || value ~ /\$\{/) unknown("해석하지 못한 별칭 " rf[i] ":" rl[i])
                else add_map(h, url, value, i)
            } else if (rd[i] == "aliasmatch" || rd[i] == "scriptaliasmatch")
                unknown("정규식 별칭 " rf[i] ":" rl[i])
            else if (rd[i] == "userdir" && tolower(ra[i, 1]) != "disabled")
                unknown("사용자 홈 디렉터리 공개 " rf[i] ":" rl[i])
        }
    }
}
function join_url(url, rest) { return url == "/" ? (rest == "" ? "/" : rest) : url rest }
function add_point(h, url, dir, s,    key) {
    key=h SUBSEP url SUBSEP dir
    if (key in point_seen) return
    point_seen[key]=1; points++
    point_host[points]=h; point_url[points]=url; point_dir[points]=dir; point_section[points]=s
}
function rest_of(path, top) { return top == "/" ? (path == "/" ? "" : path) : substr(path, length(top)+1) }
function build_points(    m, s, best, h) {
    for (m=1; m<=maps; m++) {
        add_point(map_host[m], map_url[m], map_dir[m], 0)
        for (s=1; s<=sections; s++)
            if ((stype[s] == "directory" || stype[s] == "htaccess") && (shost[s] == 0 || shost[s] == map_host[m]) &&
                sarg[s] != map_dir[m] && under(sarg[s], map_dir[m]))
                add_point(map_host[m], join_url(map_url[m], rest_of(sarg[s], map_dir[m])), sarg[s], s)
    }
    for (h=0; h<=hosts; h++) if (served[h]) for (s=1; s<=sections; s++) {
        if (stype[s] != "location" || (shost[s] != 0 && shost[s] != h) || sarg[s] !~ /^\//) continue
        best=0
        for (m=1; m<=maps; m++) if (map_host[m] == h && under(sarg[s], map_url[m]) &&
            (!best || length(map_url[m]) > length(map_url[best]))) best=m
        if (best) add_point(h, sarg[s], join_url(map_dir[best], rest_of(sarg[s], map_url[best])), s)
    }
}
# Directory sections apply from the shortest path to the longest, then in order.
function order_directories(    s, i, k) {
    for (s=1; s<=sections; s++) if (stype[s] ~ /^(directory|directoryglob|htaccess)$/) {
        for (i=directories; i>0 && later(directory_order[i], s); i--) directory_order[i+1]=directory_order[i]
        directory_order[i+1]=s; directories++
    }
}
function parts(path) { return path == "/" ? 0 : gsub(/\//, "/", path) }
function later(a, b) {
    if (parts(sarg[a]) != parts(sarg[b])) return parts(sarg[a]) > parts(sarg[b])
    if ((stype[a] == "htaccess") != (stype[b] == "htaccess")) return stype[a] == "htaccess"
    return (shost[a] != 0) > (shost[b] != 0)
}

# ---- merged value of one feature at one location ---------------------------

function options_value(value, i, name,    k, item, sign, all, started) {
    started=0
    for (k=1; k<=rn[i]; k++) {
        item=tolower(ra[i, k]); sign=substr(item, 1, 1)
        if (sign == "+" || sign == "-") item=substr(item, 2)
        else { if (!started) { value=0; started=1 } sign="+" }
        all=(item == "all" && name != "symlinksifownermatch")
        if (item == name || all || (name == "includes" && item == "includesnoexec")) value=(sign == "+")
    }
    return value
}
function override_value(i, category,    k, item) {
    if (tolower(ra[i, 1]) == "none") return 0
    for (k=1; k<=rn[i]; k++) {
        item=tolower(ra[i, k]); sub(/=.*/, "", item)
        if (item == "all" || item == category) return 1
    }
    return 0
}
function apply(s, with_conditional,    k, i, item) {
    for (k=1; k<=row_count[s]; k++) {
        i=row_of[s, k]
        if (rc[i] && !with_conditional) continue
        if (feature_kind == "options" && rd[i] == "options") { result_value=options_value(result_value, i, feature); setter=i }
        else if (feature_kind == "override" && rd[i] == "allowoverride") { result_value=override_value(i, feature); setter=i }
        else if (feature_kind == "last" && rd[i] == feature) { result_value=tolower(ra[i, 1]); setter=i }
        else if (feature_kind == "handler" && rd[i] == "addhandler") {
            for (item=2; item<=rn[i]; item++) if (handler_ext(ra[i, item]) == feature) result_value=tolower(ra[i, 1])
        }
    }
}
function value_at(p, with_conditional,    h, k, s, dir, url) {
    h=point_host[p]; dir=point_dir[p]; url=point_url[p]
    result_value=feature_default; setter=0
    apply(0, with_conditional)
    if (h) apply(host_section[h], with_conditional)
    for (k=1; k<=directories; k++) {
        s=directory_order[k]
        if (shost[s] != 0 && shost[s] != h) continue
        if (stype[s] == "directoryglob" ? dir ~ (glob(sarg[s]) "(/.*)?$") : under(dir, sarg[s]))
            if (!(scond[s] && !with_conditional)) apply(s, with_conditional)
    }
    # A regular expression is not evaluated; its effect is only a possibility.
    for (s=1; s<=sections; s++) {
        if (shost[s] != 0 && shost[s] != h) continue
        if (stype[s] ~ /^directorymatch/ && with_conditional) apply(s, 1)
    }
    if (files_section) apply(files_section, with_conditional)
    if (feature_kind != "override") for (s=1; s<=sections; s++) {
        if (shost[s] != 0 && shost[s] != h) continue
        if (stype[s] == "location" && under(url, sarg[s])) apply(s, with_conditional)
        else if (stype[s] ~ /^location(match|glob)/ && with_conditional) apply(s, 1)
    }
    return result_value
}
function select_feature(kind, name, initial) { feature_kind=kind; feature=name; feature_default=initial }
function enables(i) {
    if (feature_kind == "options" && rd[i] == "options") return options_value(0, i, feature)
    if (feature_kind == "last" && rd[i] == feature) return is_on(tolower(ra[i, 1]))
    return 0
}
function is_on(value) {
    if (feature == "limitrequestbody") return value ~ /^0+$/
    if (feature == "dav") return value != "" && value != "off"
    return value == 1
}
# A section without the directive has the value of the location above it.
function relevant(p,    s, k, name) {
    s=point_section[p]; name=(feature_kind == "last" ? feature : feature_kind == "options" ? "options" : "allowoverride")
    if (!s) return 1
    for (k=1; k<=row_count[s]; k++) if (rd[row_of[s, k]] == name) return 1
    return 0
}
# Counts of locations: on_count, off_count, maybe_count.
function evaluate(label_on, label_off,    p, first, second, i, reached, s, m, cause) {
    on_count=off_count=maybe_count=0
    for (p=1; p<=points; p++) {
        if (!relevant(p)) continue
        first=value_at(p, 0); i=setter; second=value_at(p, 1)
        cause=(i ? show(i) : "지정 없음 (기본값)")
        if (is_on(first) != is_on(second)) { maybe_count++; note("- " place(p) ": 확인 필요 — " show(setter)) }
        else if (is_on(first)) { on_count++; note("- " place(p) ": " label_on " — " cause) }
        else { off_count++; note("- " place(p) ": " label_off " — " cause) }
    }
    # Enabling lines that no known location uses, such as Files sections.
    for (i=1; i<=rows; i++) {
        if (!enables(i) || (rh[i] != 0 && !served[rh[i]])) continue
        s=rs[i]; reached=0
        if (s == 0 || stype[s] == "host") reached=1
        else if (stype[s] == "directory" || stype[s] == "htaccess") {
            for (m=1; m<=maps; m++) if (under(sarg[s], map_dir[m]) || under(map_dir[m], sarg[s])) reached=1
        } else if (stype[s] == "location") reached=1
        if (reached) continue
        if (stype[s] == "directory") note("- 서비스 경로가 아닌 구역의 설정: " show(i))
        else { maybe_count++; note("- 적용 위치 확인 필요: " show(i)) }
    }
}
function place(p) { return host_label[point_host[p]] " " point_url[p] " (" point_dir[p] ")" }

# ---- .htaccess -----------------------------------------------------------

function override_category(directive) {
    if (directive == "options") return "options"
    if (directive ~ /^(auth|require|satisfy)/) return "authconfig"
    if (directive ~ /^(order|allow|deny)$/) return "limit"
    if (directive ~ /^(directoryindex|index|expires|adddescription|addicon)/) return "indexes"
    if (directive ~ /^(limitrequestbody|serversignature)$/) return "all"
    return "fileinfo"
}
function scan_access_files(    list, count, i, p, category, path, dir, node, before, k, first, second) {
    split("authconfig fileinfo indexes limit options all", category, " ")
    for (p=1; p<=points; p++) for (k=1; k<=6; k++) {
        select_feature("override", category[k], version < 2.3 ? 1 : 0)
        first=value_at(p, 0); second=value_at(p, 1)
        if (first || second) row_path("override", point_dir[p])
    }
    for (i=1; i<=rows; i++) {
        if (rd[i] == "allowoverridelist" && tolower(ra[i, 1]) != "none") { note("- 재정의 허용 목록: " show(i)); unknown("AllowOverrideList로 허용한 .htaccess 지시자") }
        if (rd[i] == "accessfilename") for (k=1; k<=rn[i]; k++) row_path("accessfile", ra[i, k])
    }
    count=split(ENVIRON["CIIP_APACHE_ACCESS_FILES"], list, "\n")
    for (i=1; i<=count; i++) if (list[i] != "") {
        path=list[i]; dir=path; sub(/\/[^\/]*$/, "", dir); if (dir == "") dir="/"
        before=rows; depth=0; section[0]=0; host[0]=0
        section[1]=new_section("htaccess", dir, path, 0, 0); host[1]=0; active[1]=1; methods[1]=0; conditions[1]=""; depth=1
        access_section[++access_count]=sections
        node=++nodes; node_path[node]=path; child_count[node]=0; next_child[node]=1
        walk(node); depth=0
        access_first[access_count]=before+1; access_last[access_count]=rows
    }
}
# Keep only the lines that AllowOverride permits at that directory.
function filter_access_files(    a, i, p, k, category, any, every, seen) {
    for (a=1; a<=access_count; a++) for (i=access_first[a]; i<=access_last[a]; i++) {
        category=override_category(rd[i]); any=0; every=1; seen=0
        for (p=1; p<=points; p++) if (under(sarg[access_section[a]], point_dir[p]) && point_dir[p] == nearest[access_section[a], point_host[p]]) {
            seen=1
            select_feature("override", category, version < 2.3 ? 1 : 0)
            if (value_at(p, 0)) any=1; else every=0
            if (value_at(p, 1)) any=1; else every=0
        }
        if (!seen || !any) { rd[i]="(허용되지 않음) " rd[i]; continue }
        if (!every) rc[i]=1
    }
}
function find_nearest(    a, p, h, s) {
    for (a=1; a<=access_count; a++) { s=access_section[a]
        for (p=1; p<=points; p++) { h=point_host[p]
            if (under(sarg[s], point_dir[p]) && length(point_dir[p]) > length(nearest[s, h])) nearest[s, h]=point_dir[p] }
    }
}

# ---- items ---------------------------------------------------------------

function list_rows(pattern, title,    i, count) {
    count=0
    for (i=1; i<=rows; i++) if (rd[i] ~ pattern && (rh[i] == 0 || served[rh[i]])) { count++; note("- " title ": " show(i)) }
    return count
}
function proxied(h,    i) {
    for (i=1; i<=rows; i++) if ((rh[i] == 0 || rh[i] == h) && is_proxy(i)) return i
    return 0
}
function is_proxy(i,    k, flags) {
    if (rd[i] ~ /^(proxypass|proxypassmatch)$/) return ra[i, rn[i] > 1 && ra[i, 1] ~ /^[\/^~(]/ ? 2 : 1] != "!"
    if (rd[i] ~ /^(proxypassreverse|proxyremote|proxyremotematch|balancermember|proxyexpressdbmfile|jkmount|proxypassreversecookiedomain|proxypassreversecookiepath|proxypassinherit)$/) return rd[i] !~ /cookie|inherit/
    if (rd[i] ~ /^(proxyrequests|proxyexpressenable)$/) return tolower(ra[i, 1]) == "on"
    if (rd[i] == "sethandler") return tolower(ra[i, 1]) ~ /^proxy:/
    if (rd[i] == "addhandler") return tolower(ra[i, 1]) ~ /^proxy:/
    if (rd[i] == "rewriterule") { flags=tolower(ra[i, 3]); gsub(/[\[\] ]/, "", flags); return ("," flags ",") ~ /,(p|proxy),/ }
    return 0
}
function is_mapping(i,    value) {
    value=tolower(ra[i, 1])
    if (rd[i] == "sethandler") return value != "none" && value != "default-handler"
    if (rd[i] == "addhandler") return value != "type-map" && value != "send-as-is"
    if (rd[i] == "addtype") return value ~ /^application\/x-(httpd|php|perl|python|ruby)|server-parsed/
    return rd[i] ~ /^(scriptalias|scriptaliasmatch|action|script|wsgiscriptalias|wsgiscriptaliasmatch|fcgidwrapper|fastcgiserver|fastcgiexternalserver|jkmount|jkmountfile|passengerenabled|perlhandler|perlresponsehandler|pythonhandler|luamaphandler|cgimapextension)$/
}
function cgi_loaded() { return index(modules, " cgi_module ") || index(modules, " cgid_module ") }
# These lines run a program only through mod_cgi or mod_cgid.
function needs_cgi(i) {
    if (rd[i] ~ /^(addhandler|sethandler)$/) return tolower(ra[i, 1]) == "cgi-script"
    return rd[i] ~ /^scriptalias(match)?$/
}
function handler_ext(text) { sub(/^[.]/, "", text); return tolower(text) }
# 1 when the text can end only with a letter, digit or "_", so that \b after it needs no lookahead.
function ends_word(text) {
    gsub(/\[([A-Za-z0-9_](-[A-Za-z0-9_])?)+\]/, "x", text)
    return text ~ /[A-Za-z0-9_)]$/ && text !~ /(\\[^dwb]|[^A-Za-z0-9_)*+?.])[|)]/
}
# An Apache pattern as an awk expression after "i" (any letter case) or "c". Empty when it uses
# syntax that awk reads differently.
function awk_pattern(text,    out, i, c, size, atom, group, any_case, end, negated, class) {
    any_case=sub(/^[(][?]i[)]/, "", text)
    if (any_case) { if (text ~ /\\[A-Z]/) return ""; text=tolower(text) }
    # atom: 0 nothing to repeat or close, 1 may be repeated, 2 may only be closed.
    size=length(text)
    for (i=1; i<=size; i++) {
        c=substr(text, i, 1)
        if (c == "\\") {
            c=substr(text, ++i, 1); atom=1
            if (c == "d") out=out "[0-9]"
            else if (c == "w") out=out "[A-Za-z0-9_]"
            # \b is read only where a word and the pattern end together.
            else if (c == "b" && !group && ends_word(substr(text, 1, i-2)) && substr(text, i+1, 1) ~ /^[|]?$/) {
                out=out "([^A-Za-z0-9_]|$)"; atom=2
            }
            else if (c == "" || c ~ /[A-Za-z0-9\\^]/ || c == "[" || c == "]") return ""
            else out=out "[" c "]"
        } else if (c == "[") {
            negated=(substr(text, i+1, 1) == "^"); i+=1+negated
            end=index(substr(text, i), "]"); if (end < 2) return ""
            class=substr(text, i, end-1); gsub(/\\[.]/, ".", class); if (index(class, "\\") || index(class, "[")) return ""
            # Programs disagree on any other hyphen between two characters.
            c=class; gsub(/[0-9]-[0-9]|[a-z]-[a-z]|[A-Z]-[A-Z]/, "x", c); if (c ~ /.-./) return ""
            out=out "[" (negated ? "^" : "") class "]"; i+=end-1; atom=1
        } else if (c == "(") {
            if (substr(text, i+1, 1) == "?") { if (substr(text, i+2, 1) != ":") return ""; i+=2 }
            out=out "("; group++; atom=0
        } else if (c == ")") { if (!atom || !group) return ""; out=out c; group--; atom=1 }
        else if (c == "|") { if (!atom) return ""; out=out c; atom=0 }
        else if (c ~ /[*+?]/) {
            if (atom != 1 || substr(text, i+1, 1) ~ /[*+]/) return ""
            if (substr(text, i+1, 1) == "?") i++
            out=out c; atom=2
        } else if (c ~ /[{}]/ || (c == "$" && substr(text, i+1, 1) !~ /^[|)]?$/)) return ""
        else { out=out c; atom=(c == "^" || c == "$" ? 2 : 1) }
    }
    return atom && !group ? (any_case ? "i" : "c") out : ""
}
# 1: the pattern matches the text, 0: it does not, 2: unknown.
function pattern_state(pattern, text) {
    if (!(pattern in awk_patterns)) awk_patterns[pattern]=awk_pattern(pattern)
    if (awk_patterns[pattern] == "") return 2
    if (awk_patterns[pattern] ~ /^i/) text=tolower(text)
    return text ~ substr(awk_patterns[pattern], 2) ? 1 : 0
}
function files_state(s, name) {
    return stype[s] == "files" ? (name ~ (glob(sarg[s]) "$")) + 0 : pattern_state(sarg[s], name)
}
# 1 when a text has the extension after a dot, also inside a group. /cgi-bin/ and
# cgi.example.com do not count as .cgi.
function mentions(text, ext) {
    gsub(/\\[.]|\[[.]\]/, ".", text); gsub(/\\[A-Za-z]/, " ", text); text=tolower(text); ext=tolower(ext)
    if (ext !~ /^[a-z0-9_-]+$/) return index(text, "." ext) > 0
    return text ~ ("[.]([^/]*[].(|:?])?" ext "([^a-z0-9_.-]|[.][^a-z0-9]|[.]?$)")
}
# The same for a rule on file names, where the extension may also stand without a dot.
function names_ext(text, ext) {
    if (mentions(text, ext)) return 1
    gsub(/\\[A-Za-z]/, " ", text)
    return (" " tolower(text) " ") ~ ("[^a-z0-9]" ext "[^a-z0-9]")
}
# File names that stand for all names with an extension. Rules that name a file or limit the
# characters of a name do not cover both of the first parts.
function sample(k) { return k % 2 ? "zq7w" : "Q-9_x" }
function ending(ext, k) {
    k=int((k+1)/2)
    return "." (k == 6 || k == 8 ? toupper(ext) : k == 7 ? toupper(substr(ext, 1, 1)) substr(ext, 2) : \
                k == 9 ? substr(ext, 1, 1) toupper(substr(ext, 2, 1)) substr(ext, 3) : ext) \
        (k == 2 || k == 8 ? ".txt" : k == 3 ? ".zq7" : k == 4 ? ".a.b" : k == 5 ? "." : "")
}
# A Files section named by extension only, so it covers every directory below its parent.
function by_extension(s,    n, k, m, words) {
    if (stype[s] == "files") { if (sarg[s] ~ /^[*]([.][A-Za-z0-9*?]+)?$/) return 1 }
    else if (stype[s] != "filesmatch") return 0
    else if (sarg[s] ~ /^([(][?]i[)])?(\^?[.][*+])?(\\[.]|\[[.]\])[A-Za-z0-9()|?:]+[$]?$/) return 1
    n=split(sarg[s], words, /[^A-Za-z0-9]+/)
    for (k=1; k<=n; k++) if (words[k] != "") for (m=1; m<=7; m+=2)
        if (files_state(s, sample(m) ending(words[k], m)) == 1 && files_state(s, sample(m+1) ending(words[k], m+1)) == 1) return 1
    return 0
}
# 1 when row j takes CGI back from the files of the handler row i.
function takes_back(j, i,    k, value, on, plain) {
    if (method_only[j]) return 0
    if (rd[j] == "redirectmatch") return 1
    if (rd[j] == "rewriterule") return tolower(ra[j, 3]) ~ /[\[,](f|forbidden|g|gone|r|redirect)(=[^],]*)?[],]/
    if (rd[j] == "sethandler") return !needs_cgi(j) && (tolower(ra[j, 1]) != "none" || rd[i] == "sethandler")
    if (rd[j] ~ /^(require|deny)$/) return tolower(ra[j, 1] " " ra[j, 2]) == (rd[j] == "deny" ? "from all" : "all denied")
    if (rd[j] != "options") return 0
    for (k=1; k<=rn[j]; k++) {
        value=tolower(ra[j, k])
        if (value == "-execcgi") return 1
        if (value ~ /^[+]?(execcgi|all)$/) on=1
        else if (value !~ /^[-+]/) plain=1
    }
    return plain && !on
}
# 1 when the line j, which blocks CGI, applies to a file name with the extension ext at the
# location p. 2 when this cannot be read from the line, but the line names the extension.
function covers_name(j, name, ext, p,    s, up, state) {
    s=rs[j]
    if (rh[j] != 0 && rh[j] != point_host[p]) return 0
    if (rd[j] ~ /^(redirectmatch|rewriterule)$/) {
        # A rule that sends every address elsewhere, such as to HTTPS, does not block CGI.
        state=(rd[j] == "redirectmatch" && ra[j, 1] ~ /^([0-9]+|gone|permanent|temp|seeother)$/ ? 2 : 1)
        if (!reaches(j, p) || !mentions(ra[j, state], ext)) return 0
        if (rd[j] == "redirectmatch") return url_state(ra[j, state], name, "/")
        # In a folder the address starts below that folder.
        return rewrites(j, p) ? url_state((tolower(ra[j, 3]) ~ /[\[,](nc|nocase)[],]/ ? "(?i)" : "") ra[j, 1], name,
                                          s && stype[s] != "host" ? "" : "/") : 0
    }
    if (stype[s] == "location") return rd[j] != "sethandler" && reaches(j, p) == 1
    if (stype[s] ~ /^files/) {
        up=sparent[s]
        if (stype[up] ~ /^(directory|htaccess)$/ && !under(point_dir[p], sarg[up])) return 0
        if (stype[up] == "directoryglob" && point_dir[p] !~ (glob(sarg[up]) "(/.*)?$")) return 0
        state=files_state(s, name)
        return state == 2 && !names_ext(sarg[s], ext) ? 0 : state
    }
    if (stype[s] == "locationmatch") {
        state=url_state(sarg[s], name, "/")
        return state == 2 && !mentions(sarg[s], ext) ? 0 : state
    }
    if (stype[s] ~ /(match|glob)$/) return mentions(sarg[s], ext) ? 2 : 0
    return rc[j] && reaches(j, p) && mentions(rw[j], ext) ? 2 : 0
}
# The state for a file name in the document root and in a folder below it.
function url_state(pattern, name, start,    top) {
    top=pattern_state(pattern, start name)
    return top == pattern_state(pattern, start "zq7w/" name) ? top : 0
}
# 1 when the RewriteRule j is in use at the location p. A virtual host does not take over the
# rules of the main server unless RewriteOptions says so. RewriteEngine of the server also
# covers its folders.
function rewrites(j, p,    k, on, folder, inherits, own, kept) {
    folder=(rs[j] && stype[rs[j]] != "host")
    for (k=1; k<=rows; k++) {
        if (rd[k] == "rewriteoptions" && tolower(ra[k, 1]) ~ /^inherit/ && (!rh[k] || rh[k] == point_host[p]) &&
            (!rs[k] || stype[rs[k]] == "host")) inherits=1
        if (rd[k] == "rewriteoptions") kept=1
        if (rd[k] != "rewriteengine") continue
        # The value of the folder or virtual host itself comes first.
        if (folder ? rs[k] == rs[j] : rh[k] == point_host[p] && (!rs[k] || stype[rs[k]] == "host")) { on=(tolower(ra[k, 1]) == "on"); own=1 }
        else if (!own && (folder ? reaches(k, p) : !rs[k])) on=(tolower(ra[k, 1]) == "on")
    }
    # Rewrite lines of a later section replace the rules of a folder, unless they are inherited.
    if (stype[rs[j]] == "directory" && !kept) for (k=1; k<=rows; k++)
        if (rd[k] ~ /^rewrite(engine|cond|rule)$/ && !rc[k] && reaches(k, p) == 1 && replaces(rs[k], rs[j])) return 0
    return on && (folder || rh[j] == point_host[p] || inherits)
}
# 1 when the section a is merged after the directory section b.
function replaces(a, b) {
    if (stype[a] == "location") return 1
    return stype[a] == "directory" && (parts(sarg[a]) > parts(sarg[b]) || (sarg[a] == sarg[b] && shost[a] == shost[b] && a > b))
}
function removes_handler(j, ext,    k) {
    if (rd[j] == "removehandler") for (k=1; k<=rn[j]; k++) if (handler_ext(ra[j, k]) == ext) return 1
    return 0
}
# 1 when the folders of the location p keep the CGI handler of an extension.
# files_override decides the Files sections.
function keeps_handler(ext, p,    j, reach) {
    select_feature("handler", ext, ""); if (value_at(p, 0) != "cgi-script") return 0
    for (j=1; j<=rows; j++) if (removes_handler(j, ext) && (reach=reaches(j, p)))
        if (reach == 1 || stype[rs[j]] !~ /^files/) return 0
    return 1
}
# 1 when lines for the same files may take CGI back from every file that the handler row i runs.
# The order in which sections merge is not followed: a reviewer decides those cases.
# AddHandler also runs t.cgi.txt and t.CGI. middle_runs and case_runs give the end of a name
# that still runs although t.<ext> is blocked.
function files_override(i, p,    n, k, m, j, words, name, state, found, tried, open) {
    if (rd[i] == "addhandler") for (k=2; k<=rn[i]; k++) words[++n]=handler_ext(ra[i, k])
    else if (files_section) n=split(sarg[files_section], words, /[^A-Za-z0-9]+/)
    else return 0
    for (k=1; k<=n; k++) if (words[k] != "") {
        if (rd[i] == "addhandler" && !keeps_handler(words[k], p)) continue
        found=0
        # 1 and 2 are t.<ext>, up to 10 have more behind it, up to 18 differ in letter case.
        for (m=1; m<=18; m++) {
            if (m > 10 && (open || toupper(words[k]) == words[k])) break
            name=sample(m) ending(words[k], m)
            if (files_section && files_state(files_section, name) != 1) continue
            tried=1; state=0
            for (j=1; j<=rows && !state; j++)
                if (takes_back(j, i) || (rd[i] == "addhandler" && removes_handler(j, words[k]))) state=covers_name(j, name, words[k], p)
            if (m <= 2) found+=(state > 0)
            if (state) continue
            open=1
            if (m > 10) case_runs=ending(words[k], m)
            else if (m > 2 && found == 2) middle_runs=ending(words[k], m)
            break
        }
    }
    if (tried) return !open
    # No sample name fits the section of the handler: only lines for the same files count.
    for (j=1; j<=rows; j++) if (takes_back(j, i) && (rh[j] == 0 || rh[j] == point_host[p]))
        if (stype[rs[j]] == "location" ? covers_name(j, "", "", p) : stype[rs[j]] ~ /^files/ && (sarg[rs[j]] == "*" || sarg[rs[j]] == sarg[files_section])) return 1
    return 0
}
# 1 when the media type of row i runs t.<ext> at the location p. Any line that may change
# this leaves the case to a reviewer.
function type_runs_cgi(i, p,    j, k, m, ext) {
    if (rc[i] || tolower(ra[i, 1]) != "application/x-httpd-cgi" || rn[i] != 2 || reaches(i, p) != 1) return 0
    ext=handler_ext(ra[i, 2])
    for (j=1; j<=rows; j++) {
        if (j == i) continue
        if (rd[j] ~ /^(sethandler|forcetype|removetype|removehandler)$/) return 0
        if (rd[j] ~ /^add(type|handler)$/) for (k=2; k<=rn[j]; k++) if (handler_ext(ra[j, k]) == ext) return 0
        if (rd[j] ~ /^(alias|aliasmatch|scriptalias|scriptaliasmatch)$/ && ra[j, 1] ~ /^\^?\/(\(|$)/ && reaches(j, p)) return 0
        if (!takes_back(j, i)) continue
        for (m=1; m<=2; m++) {
            if (covers_name(j, sample(m) "." ext, ext, p)) return 0
            if (stype[rs[j]] ~ /^files/ && reaches(j, p) && files_state(rs[j], sample(m) "." ext)) return 0
        }
        if (rc[j] || stype[rs[j]] ~ /^(directory|location)(match|glob)$/) { if (reaches(j, p)) return 0 }
        else if (rd[j] ~ /^(require|deny)$/ && reaches(j, p) == 1 && opened_again(j, p) != 1) return 0
    }
    return 1
}
# 1 for a later grant, -1 if merging keeps the denial or is unclear, 0 if no grant matches.
function opened_again(j, p,    k, n, r, merged_and, unclear) {
    for (k=1; k<=rows; k++) if (rd[k] == (rd[j] == "deny" ? "allow" : "require") && !rc[k] && reaches(k, p) == 1 && replaces(rs[k], rs[j]) &&
        tolower(ra[k, 1] " " ra[k, 2]) == (rd[k] == "allow" ? "from all" : "all granted")) {
        if (rd[k] == "allow") return 1
        merged_and=0
        for (n=1; n<=row_count[rs[k]]; n++) {
            r=row_of[rs[k], n]
            # The last directive of a section wins. A conditional one stays unclear.
            if (rd[r] == "authmerging" && merged_and >= 0) {
                merged_and=(rc[r] ? -1 : rn[r] != 1 || tolower(ra[r,1]) !~ /^(off|or)$/ ? r : 0)
                if (rc[r]) unclear=r
            }
        }
        if (!merged_and) return 1
        note("- 접근 권한 병합 확인: " show(merged_and < 0 ? unclear : merged_and))
    }
    return merged_and ? -1 : 0
}
# 1 when row i makes files at the location p CGI programs and no line takes that back.
function runs_cgi(i, p,    s, found) {
    if (rd[i] == "addtype") return type_runs_cgi(i, p)
    if (rc[i] || rd[i] !~ /^(addhandler|sethandler)$/ || !needs_cgi(i)) return 0
    s=rs[i]; files_section=0
    if (reaches(i, p) != 1) {
        if (!by_extension(s) || (rh[i] != 0 && rh[i] != point_host[p])) return 0
        if (stype[sparent[s]] ~ /^(directory|htaccess)$/ && !under(point_dir[p], sarg[sparent[s]])) return 0
        if (sparent[s] && stype[sparent[s]] !~ /^(host|directory|htaccess)$/) return 0
        files_section=s
    }
    found=keeps_cgi(i, p); files_section=0
    return found
}
function keeps_cgi(i, p,    j, k, value, reach) {
    for (j=1; j<=rows; j++) if (rd[j] == "require" && !rc[j] && stype[rs[j]] == "directory" &&
        takes_back(j, i) && reaches(j, p) == 1 && opened_again(j, p) < 0) return 0
    for (j=1; j<=rows; j++) if (rd[j] == "sethandler" && !needs_cgi(j)) {
        value=tolower(ra[j, 1]); reach=reaches(j, p)
        # files_override decides these by the order in which they merge.
        if (reach == 2 && stype[rs[j]] ~ /^files/ && (files_section || rd[i] == "addhandler")) continue
        if (value == "none") { if (rd[i] == "sethandler" && reach && (rc[j] || (files_section && reach == 2))) return 0 }
        else if (reach == 1 || (reach == 2 && (value == "default-handler" || (files_section && sarg[rs[j]] == sarg[files_section])))) return 0
    }
    if (files_override(i, p)) return 0
    if (files_section) { select_feature("options", "execcgi", version < 2.3); if (!value_at(p, 0)) return 0 }
    # The value merged last decides.
    if (rd[i] == "sethandler") { select_feature("last", "sethandler", ""); return value_at(p, 0) == "cgi-script" }
    for (k=2; k<=rn[i]; k++) if (keeps_handler(handler_ext(ra[i, k]), p)) return 1
    return 0
}
function tls_hint(    i, k, text) {
    for (i=1; i<=rows; i++) {
        if (rh[i] && !served[rh[i]]) continue
        if (rd[i] ~ /^(remoteipheader|remoteipproxyprotocol)$/) return i
        if (rd[i] ~ /^(rewritecond|setenvif|setenvifnocase|requestheader|header|if)$/) {
            text=""; for (k=1; k<=rn[i]; k++) text=text " " tolower(ra[i, k])
            if (text ~ /x-forwarded-(proto|ssl|scheme)|front-end-https/) return i
        }
    }
    return 0
}
# "on", "off" or "unknown".
function host_tls(h,    i) {
    if (!index(modules, " ssl_module ") && !index(modules, " gnutls_module ")) return "off"
    i=host_row("sslengine", h); if (!i) i=host_row("gnutlsenable", h)
    tls_row=i
    if (i && rc[i]) return "unknown"
    if (i) return tolower(ra[i, 1]) ~ /^(on|optional)$/ ? "on" : (tolower(ra[i, 1]) == "off" ? "off" : "unknown")
    return host_https_port[h] ? "unknown" : "off"
}
function everything(pattern) { return pattern ~ /^(\^|[.][*]|\^[.][*]\$?|\([.][*]\)|\^\([.][*]\)\$?|\^\/|\^\/\?|\^\/\??\(?[.][*]\)?\$?|\(\.\*\)\$|\^\$?\|\.\*)$/ }
# 2: every request goes to HTTPS, 1: some do or a condition applies, 0: none.
# 1 when another rule can answer some requests before the Redirect in row i.
# mod_rewrite and mod_proxy run before mod_alias, and Redirect lines apply in
# order with those of the virtual host first.
function redirect_bypass(i, h,    j, k, s, target, engine) {
    for (j=1; j<=rows; j++) if (rh[j] == h && rd[j] == "rewriteengine" && tolower(ra[j, 1]) == "on") engine=1
    for (j=1; j<=rows; j++) {
        if (j == i || (rh[j] != 0 && rh[j] != h)) continue
        s=rs[j]; target=""
        if (rd[j] ~ /^redirect(permanent|temp|match)?$/) {
            k=1
            if (rd[j] ~ /^redirect(match)?$/ && tolower(ra[j, 1]) ~ /^([0-9][0-9][0-9]|permanent|temp|seeother|gone)$/) k=2
            if (k == 2 && tolower(ra[j, 1]) ~ /^(gone|4..|5..)$/) continue
            target=(rn[j] > k ? ra[j, k+1] : ra[j, k])
            if (tolower(target) ~ /^"?https:\/\//) continue
            if (s != 0 && stype[s] != "host") { if (rs[i] != 0 && stype[rs[i]] != "host") return j; continue }
            if ((rh[j] == rh[i] && j < i) || (rh[j] != 0 && rh[i] == 0)) return j
        } else if (rd[j] == "rewriterule") {
            if (engine && rh[j] == h && ra[j, 2] != "-" && tolower(ra[j, 2]) !~ /^https:\/\//) return j
        } else if (rd[j] ~ /^proxypass(match)?$/ && is_proxy(j)) return j
    }
    return 0
}
function host_redirect(h,    pass, owner, i, k, first, target, best, conditions, clean, engine, text, s, flags, earlier) {
    best=0; redirect_row=0; redirect_other=0
    for (pass=0; pass<=1; pass++) {
        if (pass == 1 && !h) break
        owner=(pass ? host_section[h] : 0); conditions=0; clean=1; engine=0; earlier=0
        for (i=1; i<=rows; i++) {
            if (rh[i] != (pass ? h : 0)) continue
            s=rs[i]
            if (rd[i] == "rewriteengine" && s == owner) engine=(tolower(ra[i, 1]) == "on")
            if (rd[i] == "rewritecond") {
                conditions++; text=tolower(ra[i, 1] " " ra[i, 2])
                if (text !~ /^%\{https\} (=?off|!=?on|\^off\$|!\^on\$)$/ && text !~ /^%\{server_port\} (80|\^80\$|!443|!\^443\$|!=443)$/ && text !~ /^%\{request_scheme\} (http|=http|\^http\$|!https|!=https)$/) clean=0
                continue
            }
            target=""; first=1
            if (rd[i] ~ /^redirect(permanent|temp|match)?$/) {
                k=1
                if (rd[i] == "redirect" || rd[i] == "redirectmatch") if (tolower(ra[i, 1]) ~ /^([0-9][0-9][0-9]|permanent|temp|seeother|gone)$/) k=2
                if (rn[i] > k) { first=(rd[i] == "redirectmatch" ? everything(ra[i, k]) : ra[i, k] == "/"); target=ra[i, k+1] }
                else { target=ra[i, k]; first=(stype[s] == "location" && sarg[s] == "/") }
                if (tolower(target) !~ /^"?https:\/\//) continue
                if (s != owner && !(stype[s] == "location" && sarg[s] == "/")) first=0
                redirect_row=i
                if (first && !rc[i] && !(k=redirect_bypass(i, h))) return 2
                if (first && k) redirect_other=k
                best=1
            } else if (rd[i] == "rewriterule") {
                flags=tolower(ra[i, 3])
                if (tolower(ra[i, 2]) ~ /^https:\/\//) {
                    # Per-directory rules see the path without its leading slash.
                    first=(everything(ra[i, 1]) && clean && !earlier && !rc[i] && (s == owner ? engine : 0) && flags !~ /(^|[\[,])p([\],]|$)/)
                    # Rules of the main server reach a host only with RewriteOptions Inherit.
                    if (!pass && h) { conditions=0; clean=1; continue }
                    redirect_row=i; if (first) return 2
                    best=1
                } else if (pass || !h) earlier=1  # An earlier rule can end processing for some requests.
                conditions=0; clean=1
            }
        }
    }
    return best
}
function required_codes(h, wanted, count,    below, i, k, code, have, missing, any) {
    split("", have); split("", below); any=0
    for (i=1; i<=rows; i++) {
        if (rd[i] != "errordocument" || (rh[i] != 0 && rh[i] != h)) continue
        if (rs[i] != 0 && stype[rs[i]] != "host") {
            if (!(stype[rs[i]] == "location" && sarg[rs[i]] == "/") && !(stype[rs[i]] ~ /^(directory|htaccess)$/ && under(docroot[h], sarg[rs[i]]))) {
                any=1; if (tolower(ra[i, 2]) == "default") below[ra[i, 1]]=1
                continue
            }
        }
        if (rc[i]) { any=1; continue }
        have[ra[i, 1]]=(tolower(ra[i, 2]) != "default")
        if (have[ra[i, 1]]) any=1
    }
    missing=""
    for (k=1; k<=count; k++) {
        if (!have[wanted[k]]) missing=missing " " wanted[k]
        else if (below[wanted[k]]) missing=missing " " wanted[k] "(일부 경로는 기본 페이지)"
    }
    missing_codes=missing
    return missing == "" ? 2 : any
}

# 1 when the line of row i also covers the location p, 2 when only some files there.
function reaches(i, p,    s) {
    s=rs[i]
    if (rh[i] != 0 && rh[i] != point_host[p]) return 0
    if (s == 0 || stype[s] == "host") return 1
    if (stype[s] == "directory" || stype[s] == "htaccess") return under(point_dir[p], sarg[s]) ? 1 : 0
    if (stype[s] == "location") return under(point_url[p], sarg[s]) ? 1 : 0
    return 2
}

function options_item(name, on, off, initial) { select_feature("options", name, initial); evaluate(on, off) }
function finish(result) {
    if (result == "GOOD" && incomplete) result="MANUAL"
    print "result\t" result
}

function served_hosts(plain,    h, count) {
    count=0
    for (h=0; h<=hosts; h++) if (served[h] && !(plain && host_tls(h) == "on")) count++
    return count
}
function report(    i, h, k, count, state, good, bad, maybe, wanted, filter, hidden, value, extra, token) {
    note("- 주 설정 파일: " node_path[1])
    if (scope ~ /^(tokens|errors|redirect)$/) row_path("hosts", served_hosts(scope == "redirect"))
    if (scope == "indexes") {
        if (!index(modules, " autoindex_module ")) { note("- autoindex_module: 미로드"); state=0 }
        else { note("- autoindex_module: 로드됨"); options_item("indexes", "목록 표시 켜짐", "목록 표시 꺼짐", version < 2.3); state=on_count ? 2 : maybe_count ? 1 : 0 }
        count=0; for (i=1; i<=rows; i++) if (is_proxy(i) && (!rh[i] || served[rh[i]])) { count++; note("- 프록시 전달: " show(i)) }
        finish(state == 2 ? "VULNERABLE" : (state || count) ? "MANUAL" : "GOOD")
    } else if (scope == "links") {
        options_item("followsymlinks", "링크 허용", "링크 차단", 1); state=on_count ? 2 : maybe_count ? 1 : 0
        select_feature("options", "symlinksifownermatch", 0)
        for (i=1; i<=points; i++) if (relevant(i) && value_at(i, 1) && setter) { note("- 소유자가 같은 링크만 허용: " place(i) " — " show(setter)); if (!state) state=1 }
        count=list_rows("^(alias|aliasmatch|scriptalias|scriptaliasmatch|userdir|wsgiscriptalias)$", "별칭")
        finish(state == 2 ? "VULNERABLE" : (state || count) ? "MANUAL" : "GOOD")
    } else if (scope == "ssi") {
        if (!index(modules, " include_module ")) {
            note("- include_module: 미로드"); count=0
            for (i=1; i<=rows; i++) if (is_proxy(i) && (!rh[i] || served[rh[i]])) { count++; note("- 프록시 전달: " show(i)) }
            finish(count ? "MANUAL" : "GOOD"); return
        }
        note("- include_module: 로드됨")
        options_item("includes", "Includes 켜짐", "Includes 꺼짐", version < 2.3)
        filter=0
        for (i=1; i<=rows; i++) if (!rh[i] || served[rh[i]]) {
            value=""; for (k=1; k<=rn[i]; k++) value=value " " tolower(ra[i, k])
            if ((rd[i] ~ /^(addoutputfilter|setoutputfilter|addoutputfilterbytype)$/ && value ~ / ([^ ]*;)?includes(;| |$)/) ||
                (rd[i] ~ /^(addhandler|sethandler|addtype)$/ && value ~ /server-parsed/) || (rd[i] == "xbithack" && value !~ /off/)) { note("- SSI 처리 설정: " show(i)); filters[++filter]=i }
        }
        if (!filter) note("- SSI 처리 설정(INCLUDES 필터, server-parsed): 없음")
        # The filter and the option must meet at one location to process SSI.
        select_feature("options", "includes", version < 2.3); bad=0
        for (k=1; k<=filter; k++) for (i=1; i<=points; i++)
            if (!rc[filters[k]] && reaches(filters[k], i) == 1 && value_at(i, 0) && value_at(i, 1)) { if (!bad++) note("- SSI를 처리하는 경로: " place(i)) }
        finish(bad ? "VULNERABLE" : (on_count || maybe_count) ? "MANUAL" : "GOOD")
    } else if (scope == "dav") {
        if (!index(modules, " dav_module ")) note("- dav_module: 미로드")
        else { note("- dav_module: 로드됨"); select_feature("last", "dav", ""); evaluate("WebDAV 켜짐", "WebDAV 꺼짐") }
        count=0; for (i=1; i<=rows; i++) if (is_proxy(i) && (!rh[i] || served[rh[i]])) { count++; note("- 프록시 전달: " show(i)) }
        finish(on_count ? "VULNERABLE" : (maybe_count || count) ? "MANUAL" : "GOOD")
    } else if (scope == "limits") {
        select_feature("last", "limitrequestbody", "")
        for (i=1; i<=points; i++) {
            if (!relevant(i)) continue
            value=value_at(i, 0); k=setter; state=value_at(i, 1)
            if (value != state) { maybe_count++; note("- " place(i) ": 확인 필요 — " show(setter)) }
            else if (value == "") note("- " place(i) ": 업로드 제한 지정 없음 (제품 기본값)")
            else if (is_on(value)) { on_count++; note("- " place(i) ": 업로드 크기 무제한(0) — " show(k)) }
            else note("- " place(i) ": 업로드 " value "바이트로 제한 — " show(k))
        }
        list_rows("^(limitrequestbody|limitxmlrequestbody)$", "제한 설정")
        finish(on_count ? "VULNERABLE" : "MANUAL")
    } else if (scope == "cgi") {
        options_item("execcgi", "ExecCGI 켜짐", "ExecCGI 꺼짐", version < 2.3)
        good=cgi_loaded(); count=bad=maybe=0
        note("- CGI 모듈(cgi_module, cgid_module): " (good ? "로드됨" : "미로드"))
        for (i=1; i<=rows; i++) if (!rh[i] || served[rh[i]]) {
            value=tolower(ra[i, 1]); state=(!good && needs_cgi(i))
            # This type runs only with the module and ExecCGI, which are counted on their own.
            if (rd[i] == "addtype" && value == "application/x-httpd-cgi")
                note("- CGI 실행 설정: " show(i) (good ? "" : " (CGI 모듈이 없어 실행되지 않음)"))
            if (is_mapping(i) && !state) maybe++
            if (rd[i] ~ /^(scriptalias|scriptaliasmatch|scriptinterpretersource|action|script|fcgidwrapper|fastcgiserver)$/ ||
                (rd[i] ~ /^(addhandler|sethandler)$/ && value ~ /cgi/) || (is_proxy(i) && show(i) ~ /(fcgi|scgi|uwsgi):/)) {
                if (!state) count++
                note("- CGI 실행 설정: " show(i) (state ? " (CGI 모듈이 없어 실행되지 않음)" : ""))
            }
        }
        # Other handlers such as mod_perl also need ExecCGI.
        if (good || maybe) count+=on_count+maybe_count
        if (good) for (i=1; i<=points; i++) {
            select_feature("options", "execcgi", version < 2.3)
            if (point_url[i] != "/" || point_dir[i] != docroot[point_host[i]] || !value_at(i, 0) || !value_at(i, 1)) continue
            state=0; extra=token=""
            for (k=1; k<=rows; k++) {
                middle_runs=case_runs=""
                if (!runs_cgi(k, i)) continue
                state=1
                if (middle_runs != "") extra=middle_runs
                if (case_runs != "") token=case_runs
            }
            if (state) { bad++; note("- 디렉터리 제한 없음: " place(i) " 전체에서 CGI 실행 가능") }
            if (extra != "") note(extra ~ /[.]$/ ? "- 점으로 끝나는 이름은 막지 않음: t" extra "처럼 점으로 끝나면 실행됨" : "- 이름 끝의 확장자만 차단: t" extra "처럼 중간에 있으면 실행됨")
            if (token != "") note("- 대소문자를 구분하는 차단: t" token "처럼 대소문자가 다르면 실행됨")
        }
        finish(bad ? "VULNERABLE" : count ? "MANUAL" : "GOOD")
    } else if (scope == "parent") {
        list_rows("^(allowoverride|allowoverridelist|require|order|allow|deny|satisfy|authtype|authname|authuserfile|authgroupfile|authdigestprovider|authbasicprovider)$", "설정"); finish("MANUAL")
    } else if (scope == "proxy") {
        count=0; for (i=1; i<=rows; i++) if (is_proxy(i) && (!rh[i] || served[rh[i]])) { count++; note("- 프록시 설정: " show(i)) }
        note("- 프록시 지시자: " count "건"); finish(count ? "MANUAL" : "GOOD")
    } else if (scope == "aliases") {
        count=list_rows("^(alias|aliasmatch|scriptalias|scriptaliasmatch|wsgiscriptalias|wsgiscriptaliasmatch|userdir)$", "별칭")
        note("- 별칭 지시자: " count "건"); finish(count ? "MANUAL" : "GOOD")
    } else if (scope == "mappings") {
        count=0; for (i=1; i<=rows; i++) if ((is_mapping(i) || (is_proxy(i) && show(i) ~ /(fcgi|scgi|uwsgi|ajp):/)) && (!rh[i] || served[rh[i]])) { count++; note("- 스크립트 매핑: " show(i)) }
        note("- 활성 스크립트 매핑: " count "건"); finish(count ? "MANUAL" : "GOOD")
    } else if (scope == "passwords") {
        count=0
        for (i=1; i<=rows; i++) if (!rh[i] || served[rh[i]]) {
            if (rd[i] ~ /^(authuserfile|authdbmuserfile|authdigestfile)$/) { count++; note("- 비밀번호 파일 설정: " show(i)); row_path("password", absolute(ra[i, 1])) }
            else if (rd[i] ~ /^(authbasicprovider|authdigestprovider|authtype|authdbduserpwquery|authldapurl|authbasicauthoritative)$/) note("- 인증 설정: " show(i))
        }
        if (!count) note("- 비밀번호 파일 설정: 없음")
        finish(count ? "MANUAL" : "GOOD")
    } else if (scope == "tokens") {
        i=0; for (k=1; k<=rows; k++) if (rd[k] == "servertokens") { i=k; if (rc[k]) unknown("조건 안의 ServerTokens") }
        value=i ? tolower(ra[i, 1]) : "full"; hidden=(value ~ /^prod/)
        note("- ServerTokens: " (i ? show(i) : "지정 없음 (기본값 Full, 버전과 운영체제 표시)"))
        list_rows("^serversignature$", "ServerSignature"); extra=0
        for (k=1; k<=rows; k++) if (!rh[k] || served[rh[k]]) {
            token=""; for (count=1; count<=rn[k]; count++) token=token " " tolower(ra[k, count])
            if (rd[k] == "secserversignature") { extra++; note("- Server 헤더를 바꾸는 설정: " show(k)) }
            else if (rd[k] == "header" && token ~ / (add|append|echo|merge|set|setifempty|edit|edit[*]) / && token ~ / (server|x-powered-by|via|x-aspnet-version|x-aspnetmvc-version|x-runtime-version|x-generator) /) { extra++; note("- 제품 정보를 담을 수 있는 헤더 추가: " show(k)) }
            else if (is_proxy(k) || (is_mapping(k) && (cgi_loaded() || !needs_cgi(k)))) { extra++; note("- 다른 프로그램이 헤더를 추가할 수 있는 연결: " show(k)) }
        }
        if (modules ~ / (php[0-9]*|perl|python|wsgi|passenger)_module /) { extra++; note("- 헤더를 추가할 수 있는 실행 모듈: 로드됨") }
        finish(!hidden && !incomplete && !secured() ? "VULNERABLE" : (!hidden || extra) ? "MANUAL" : "GOOD")
    } else if (scope == "roots") {
        for (h=0; h<=hosts; h++) if (served[h]) {
            note("- 문서 루트: " host_label[h] " " docroot[h] " — " (docroot_row[h] ? rf[docroot_row[h]] ":" rl[docroot_row[h]] : "지정 없음 (제품 기본값)"))
            row_path("root", docroot[h])
        }
        if (root != "") row_path("install", root)
        for (i=1; i<=rows; i++) if (rd[i] == "directoryindex" && (!rh[i] || served[rh[i]])) for (k=1; k<=rn[i]; k++) if (tolower(ra[i, k]) != "disabled") row_path("index", ra[i, k])
        for (k=1; k<=maps; k++) if (map_url[k] != "/") { note("- 별칭 경로: " host_label[map_host[k]] " " map_url[k] " → " map_dir[k] " (" rf[map_row[k]] ":" rl[map_row[k]] ")"); row_path("alias", map_dir[k]); if (map_url[k] == "/manual") row_path("manual", map_dir[k]) }
        finish("GOOD")
    } else if (scope == "tls" || scope == "redirect") {
        good=bad=maybe=count=0; hidden=0
        for (h=0; h<=hosts; h++) if (served[h]) {
            state=host_tls(h)
            if (scope == "tls") {
                count++
                note("- " host_label[h] ": TLS " (state == "on" ? "켜짐" : state == "off" ? "꺼짐" : "확인 필요") (tls_row ? " — " show(tls_row) : " (SSLEngine 지정 없음)"))
                if (state == "on") { good++; hidden++; continue }
                if (state == "unknown") { maybe++; continue }
                k=host_redirect(h); if (k == 2) { good++; note("- " host_label[h] ": 모든 요청을 HTTPS로 전환 — " show(redirect_row)) } else bad++
            } else {
                if (state == "on") { note("- " host_label[h] ": HTTPS 호스트 (전환 대상 아님)"); continue }
                if (state == "unknown") { maybe++; count++; note("- " host_label[h] ": TLS 적용 여부 확인 필요"); continue }
                count++; k=host_redirect(h)
                if (k == 2) { good++; note("- " host_label[h] ": 모든 요청을 HTTPS로 전환 — " show(redirect_row)) }
                else if (k == 1) { maybe++; note("- " host_label[h] ": 조건이나 일부 경로에만 HTTPS 전환 — " show(redirect_row)); if (redirect_other) note("- 먼저 처리되는 다른 설정: " show(redirect_other)) }
                else if (!nonlocal_host[h] && local_address[h]!="") {
                    row_path("loopback_http", local_address[h])
                    maybe++; note("- " host_label[h] ": HTTPS 전환 설정 없음, 루프백 전용 수신 주소: " local_address[h])
                } else { bad++; note("- " host_label[h] ": HTTPS 전환 설정 없음") }
            }
        }
        i=tls_hint()
        if (i) note("- 앞단에서 TLS를 처리할 가능성: " show(i))
        else if (listeners && !public_listener) { i=1; note("- 앞단에서 TLS를 처리할 가능성: 모든 Listen이 이 서버 안에서만 접속 가능한 주소") }
        if (scope == "tls") finish(!hidden && !maybe && count && !i ? (incomplete ? "MANUAL" : "VULNERABLE") : (count && good == count && hidden) ? "GOOD" : "MANUAL")
        else { if (!count) note("- HTTP 호스트: 없음"); finish(bad && !i && !incomplete ? "VULNERABLE" : (count && good == count) ? "GOOD" : "MANUAL") }
    } else if (scope == "errors") {
        count=split(required, wanted, " "); good=bad=maybe=0
        list_rows("^errordocument$", "오류 페이지")
        for (h=0; h<=hosts; h++) if (served[h]) {
            state=required_codes(h, wanted, count)
            if (state == 2) { good++; note("- " host_label[h] ": 필요한 코드(" required ") 모두 지정") }
            else if (state) { maybe++; note("- " host_label[h] ": 일부만 지정, 확인하지 못한 코드:" missing_codes) }
            else if (proxied(h)) { maybe++; note("- " host_label[h] ": 지정 없음, 연결된 다른 서버의 오류 페이지 확인 필요") }
            else if (host_redirect(h) == 2) { maybe++; note("- " host_label[h] ": 지정 없음, 모든 요청을 HTTPS로 전환") }
            else { bad++; note("- " host_label[h] ": 오류 페이지 지정 없음") }
        }
        finish(bad && !incomplete ? "VULNERABLE" : (good && !maybe && !bad) ? "GOOD" : "MANUAL")
    } else if (scope == "files") {
        for (i=1; i<=nodes; i++) row_path("config", node_path[i]); finish("GOOD")
    } else if (scope == "logs") {
        count=0
        for (i=1; i<=rows; i++) if (rd[i] ~ /^(errorlog|customlog|transferlog|forensiclog|globallog|rewritelog|scriptlog|cookielog|jklogfile|secauditlog|secdebuglog)$/ && (!rh[i] || served[rh[i]])) {
            value=ra[i, 1]; note("- 로그 설정: " show(i))
            if (rd[i] == "errorlog") count++
            if (value ~ /^[|]/ || value ~ /^(syslog|journald|systemd)/) unknown("파일이 아닌 로그 저장소 " rf[i] ":" rl[i])
            else if (value ~ /^\/(dev|proc)\//) unknown("표준 출력 등 장치로 보내는 로그 " rf[i] ":" rl[i])
            else row_path("log", absolute(value))
        }
        if (!last_row("errorlog", 0)) { note("- 로그 설정: ErrorLog 지정 없음 (제품 기본값 logs/error_log)"); row_path("log", absolute("logs/error_log")) }
        finish("GOOD")
    } else finish("MANUAL")
}
function secured(    i) { for (i=1; i<=rows; i++) if (rd[i] == "secserversignature") return 1; return 0 }

BEGIN { nodes=0; depth=0; section[0]=0; host[0]=0; sections=0; hosts=0; rows=0; points=0 }
FNR == 1 {
    if ($0 != "Included configuration files:") { failed=1; exit 1 }
    count=split(defines, name, " ")
    for (i=1; i<=count; i++) define[name[i]]=""
    if (logdir != "") define["APACHE_LOG_DIR"]=logdir
    full_version=version; split(version, part, "."); version=part[1]+part[2]/10
    if (part[2] > 9) version=part[1]+0.9
    root=no_slash(root); if (root == "/") root=""
    next
}
{
    if (!match($0, /^ +\(([0-9]+|\*)\) /)) { failed=1; exit 1 }
    path=substr($0, RLENGTH+1); level=index($0, "("); level=int((level-1)/2)
    if (path !~ /^\//) { failed=1; exit 1 }
    nodes++; node_path[nodes]=path; child_count[nodes]=0; next_child[nodes]=1; at[level]=nodes
    if (level > 1) { up=at[level-1]; child_of[up, ++child_count[up]]=nodes }
    else if (nodes > 1) { child_of[1, ++child_count[1]]=nodes }
}
# Only use the maps and rows already read for the host. These are candidate
# directives, not a second implementation of Apache's merge rules.
function access_notes(    m,i,s,h,path,url,upload,hits,found,v) {
    upload=no_slash(ENVIRON["CIIP_APACHE_UPLOAD_DIR"])
    for (m=1;m<=maps;m++) {
        h=map_host[m]; path=map_dir[m]; url=map_url[m]
        if (scope=="aliases") {
            if (!map_row[m] || rd[map_row[m]]=="documentroot") continue
        } else {
            if (upload !~ /^\// || !under(upload,path)) continue
            url=(url=="/" ? "" : no_slash(url)) rest_of(upload,path); path=upload
        }
        found++; hits=0
        for (i=1;i<=rows;i++) {
            if ((rh[i] && rh[i]!=h) || rd[i]!~/^(options|allowoverride|require)$/) continue
            s=rs[i]
            if (!((stype[s]=="directory" && under(path,sarg[s])) ||
                  (stype[s]=="location" && under(url,sarg[s])))) continue
            v=show(i)
            note("- 참고 접근 설정 " printable(path) ": " printable(v)); hits++
        }
        if (!hits) note("- 참고 접근 설정 " printable(path) ": " (incomplete?"확인 불가":"일치하는 일반 블록 없음"))
    }
    if (!found && scope=="aliases") for (i=1;i<=rows;i++) if (rd[i] ~ /alias|^userdir$/) {
        note("- 참고 별칭 대상 접근 설정: 확인 불가"); break
    }
}
function host_notes(    h,i,n,j,v,line,cert,key) {
    for (h=0;h<=hosts;h++) if (served[h]) {
        n=cert=key=0
        for (i=1;i<=rows;i++) {
            if (rh[i] && rh[i]!=h) continue
            if (scope=="tls") {
                if (rd[i]=="sslcertificatefile") cert++
                else if (rd[i]=="sslcertificatekeyfile") key++
                else continue
                line=ro[i]
                for (j=1;j<=rn[i];j++) {
                    v=ra[i,j]
                    line=line " " printable(v)
                }
            } else {
                if (rd[i]!~/^(rewriteengine|rewritecond|rewriterule|redirect(match|permanent|temp)?)$/) continue
                line=ro[i]
                for (j=1;j<=rn[i];j++) {
                    v=ra[i,j]
                    line=line " " printable(v)
                }
            }
            note("- 참고 " printable(host_label[h]) " #" (++n) ": " printable(rf[i]) ":" rl[i] " " line)
        }
        if (scope=="tls" && (n || host_tls(h)=="on"))
            note("- 참고 " printable(host_label[h]) " 인증서 참조: SSLCertificateFile " cert "건, SSLCertificateKeyFile " key "건")
        if (n>20) note("- 참고 " printable(host_label[h]) " 설정: 총 " n "건 (앞 20건만 표시, 나머지 생략)")
    }
}

END {
    if (failed || !nodes) exit 1
    reference_only=sub(/^reference_/,"",scope)
    walk(1)
    for (h=1; h<=hosts; h++) host_of_section[host_section[h]]=h
    build_hosts(); build_maps(); order_directories(); build_points()
    scan_access_files()
    if (access_count) {
        find_nearest(); filter_access_files()
        directories=0; split("", directory_order); order_directories(); build_points()
    }
    if (reference_only) {
        first_note=note_count+1
        if (scope=="aliases" || scope=="roots") access_notes()
        if (scope=="tls" || scope=="redirect") host_notes()
        for (i=first_note;i<=note_count;i++) print notes[i]
        exit
    }
    report()
    if (incomplete) note("- 설정 전체 확인: 확인 불가 (위의 확인하지 못한 범위 참고)")
    for (i=1; i<=note_count; i++) print notes[i]
}
