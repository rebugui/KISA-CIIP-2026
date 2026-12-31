# 선택한 항목만 출력한다. 로그에 원문을 남기기 전에 민감한 인수와 URL을 제외한다.
function show(s) {
    if (tolower(s) ~ /(password|passwd|passphrase|secret|token|credential|community|apikey|pwd)[[:space:]"']*[:=[:space:]]|(^|[^a-z])pass["'[:space:]]*[:=]|-----begin .*private key/ ||
        s ~ /(비밀번호|암호)[[:space:]"']*[:=]/ ||
        s ~ /[[:alnum:]+.-]+:\/\/[^[:space:]]*[@?]/) {
        print "민감한 값 생략"
        return
    }
    gsub(/[[:cntrl:]]/, " ", s)
    if (pick ~ /^(text|greeting|herald|banner|ftp_banner|telnet)$/ && length(s)>240) {
        # 바이트 단위 awk는 경계가 연속 바이트이면 해당 글자의 시작까지 물러난다.
        cut=240
        if (length("가")==3)
            while (cut>0 && substr(s,cut+1,1) ~ /[\200-\277]/) cut--
        s=substr(s,1,cut) " (이하 생략)"
    }
    print s
}
pick ~ /^(text|greeting|herald|banner|ftp_banner|telnet|syslog)$/ {
    if (/-----BEGIN .*PRIVATE KEY/) { private_block=1; print "개인 키 생략" }
    if (private_block) {
        if (/-----END .*PRIVATE KEY/) private_block=0
        next
    }
}
pick == "complexity" || pick == "su" || pick == "algorithm" {
    if (/^[[:space:]]*[*#]/) next
    if (/^[[:space:]]*[^[:space:]:=]+:/) {
        section=$1
        sub(/:.*/, "", section)
        next
    }
    if (pick == "complexity" && section != "" && /^[[:space:]]*(mindigit|minloweralpha|minupperalpha)[[:space:]]*=/)
        show(section " " $0)
    if (pick == "algorithm" && section == "usw" && /^[[:space:]]*pwd_algorithm[[:space:]]*=/)
        show(section " " $0)
    if (pick == "su" && (section == "root" || section == "default") && /^[[:space:]]*sugroups[[:space:]]*=/) {
        sub(/^[^=]*=[[:space:]]*/, "")
        sub(/[[:space:]]*#.*/, "")
        policy[section]=$0
    }
    next
}
END {
    if (pick == "su") {
        show("default=" (("default" in policy) ? (policy["default"] == "" ? "빈 값" : policy["default"]) : "설정 없음"))
        show("root=" (("root" in policy) ? (policy["root"] == "" ? "빈 값" : policy["root"]) : "설정 없음"))
    }
}
pick == "group" {
    split($0, fields, ":")
    if (fields[1] == select_arg && NF) show(fields[1] ":*:" fields[3] ":" fields[4])
    next
}
pick == "timeout" && !/^[[:space:]]*#/ && /(^|[^[:alnum:]_])TMOUT([^[:alnum:]_]|$)/ { show($0) }
pick == "trust" && NF && $1 !~ /^#/ {
    show($1 (($2 != "" && $2 !~ /^#/) ? " " $2 : ""))
}
pick == "wrappers" && !/^[[:space:]]*#/ {
    s=part $0
    if (sub(/\\[[:space:]]*$/, " ", s)) { part=s; next }
    joined=(part != "")
    part=""
    depth=sep=0
    for (i=1; i<=length(s); i++) {
        c=substr(s,i,1)
        if (c=="[") depth=1
        if (c=="]") depth=0
        if (c==":" && !depth && ++sep==2) break
    }
    if (sep<2 && !joined) next
    text=substr(s,1,i-1)
    if (sep==2) {
        n=split(substr(s,i+1), opts, ":")
        for (j=1;j<=n;j++) {
            sub(/^[[:space:]]+/, "", opts[j])
            split(opts[j], tok, /[[:space:]]+/)
            if (tolower(tok[1]) ~ /^(allow|deny|twist|spawn|severity|nice|keepalive|linger|rfc931|banners|setenv|umask|user)$/)
                text=text " : " tok[1] (opts[j]!=tok[1] ? " (인자 생략)" : "")
            else text=text " : (옵션 생략)"
        }
    }
    show(text)
}
pick == "ipf" && NF && !/^[[:space:]]*#/ { sub(/#.*/, ""); show($0) }
pick == "pf" {
    if (FILENAME==ARGV[1]) {
        if (/^[$] /) { active=($0 ~ / pfctl -sr$/); if (active) seen_pf=1; next }
        if (active && /^(pass|block|match|anchor)[[:space:]]/) live[$0]=1
    } else {
        sub(/#.*/, ""); sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "")
        if (/^(pass|block|match|anchor)[[:space:]]/) saved[$0]=1
    }
}
END {
    if (pick=="pf") {
        if (!seen_pf) print "확인 불가"
        else {
            for (s in saved) if (!(s in live)) show("설정만 " s)
            for (s in live) if (!(s in saved)) show("실행만 " s)
        }
    }
}
pick == "vs_mask" && /^[[:space:]]*local_umask[[:space:]]*=/ { show($0) }
pick == "pro_mask" && tolower($1)=="umask" { show($0) }
pick == "anonymous" && tolower($0) ~ /^[[:space:]#;]*anonymous_enable[[:space:]]*=/ { show($0) }
pick ~ /^(anon|dfstab|exim)$/ {
    $0=continued $0
    continued=""
    if (sub(/\\[[:space:]]*$/, "")) { continued=$0; next }
}
END { if (continued!="") print "확인 불가 (미완성 연속 행)" }
pick == "anon" && $1 ~ /(^|\/)share$/ && /(^|[,[:space:]"']|-o)anon[[:space:]]*=/ { show($0) }
pick == "exports" && NF && !/^[[:space:]]*#/ { show($0) }
pick == "dfstab" && $1 ~ /(^|\/)share$/ { show($0) }
pick == "sharetab" && $3=="nfs" { show($1 " " $2 " " $3 " " $4) }
pick == "inittab" && !/^[[:space:]]*[#:]/ {
    split($0, tab, ":")
    if (tab[3] ~ /^(respawn|once|wait|boot|bootwait|sysinit)$/ &&
        /(^|[\/:[:space:]])(ypbind|ypserv|(rpc\.)?yp(passwdd|xfrd|updated)|nisd|rpc\.nisd)([[:space:]]|$)|startsrc[[:space:]]+-g[[:space:]]+yp([[:space:]]|$)/) show($0)
}
pick == "privacy" {
    if (/^[[:space:]]/ && collect) { lines[n]=lines[n] "\n" $0; next }
    collect=(tolower($0) ~ /^[[:space:]]*o[[:space:]]+privacyoptions([[:space:]]|=|$)/ || /^Op/)
    if (collect) lines[++n]=$0
}
END {
    if (pick=="privacy" && (n>1 || select_arg=="review"))
        for (i=1;i<=n;i++) show(lines[i])
}
pick == "relay" {
    if (tolower($0) ~ /relaying[[:space:]]+denied|promiscuous_relay/) show($0)
    if (/^Kaccess[[:space:]]/ && /\/mail\/access([.]db)?([[:space:]]|$)/) print "Kaccess /mail/access"
}
pick == "access" && !/^[[:space:]]*#/ && toupper($2)=="RELAY" { show($1 " " $2) }
pick == "exim" && /^[[:space:]]*((hostlist[[:space:]]+)?relay_from_hosts|((accept|deny|defer|discard|drop|require|warn)[[:space:]]+)?!?hosts)[[:space:]]*=/ {
    if (/\$|[{}]|[[:space:]]lookup[[:space:]]|:\/\//) print "hosts 조회식 생략"
    else show($0)
}
pick == "networks" {
    if (!NF || /^[[:space:]]*#/) next
    if (!/^[[:space:]]/) keep=($0 ~ /^mynetworks[[:space:]]*=/)
    if (keep) show($0)
}
# 문장과 중괄호의 깊이를 추적해 같은 행에 이어진 zone도 구별한다.
pick == "transfer" || pick == "update" {
    for (i=1;i<=length($0);i++) {
        c=substr($0,i,1)
        pair=substr($0,i,2)
        if (comment) {
            if (pair=="*/") { comment=0; i++ }
            continue
        }
        if (quoted) {
            stmt=stmt c
            if (escaped) escaped=0
            else if (c=="\\") escaped=1
            else if (c=="\"") quoted=0
            continue
        }
        if (pair=="/*") { comment=1; i++; stmt=stmt " "; continue }
        if (pair=="//" || c=="#") break
        if (c=="\"") quoted=1
        if (c=="{") {
            depth++
            sub(/^[[:space:]]+/,"",stmt)
            if (tolower(stmt) ~ /^zone[[:space:]]+"/) {
                zone=stmt
                sub(/[[:space:]]+$/,"",zone)
                zone_depth=depth
            }
            if (tolower(stmt) ~ ("^allow-" pick "[[:space:]]*$")) acl_depth=depth
            if (!acl_depth) stmt=""
        }
        if (acl_depth || c!="{") stmt=stmt c
        if (c=="}") {
            if (depth<=0) broken=1
            if (acl_depth && depth==acl_depth) {
                notes[++total]=(zone!="" ? zone " " : "") stmt ";"
                acl_depth=0
            }
            if (depth==zone_depth) { zone=""; zone_depth=0 }
            depth--
        }
        if (!acl_depth && (c==";" || c=="}")) stmt=""
    }
    if (stmt!="") stmt=stmt " "
}
END {
    if (pick=="transfer" || pick=="update") {
        if (comment || quoted || depth || broken || acl_depth) print "확인 불가 (설정 범위 불명확)"
        else for (i=1;i<=total;i++) show(notes[i])
    }
}
pick == "ftp_banner" && tolower($1) ~ /^(greeting|banner|suppresshostname|suppressversion)$/ { show($0) }
pick == "ftp_account" {
    split($0, a, ":")
    if (a[1] == "ftp" || a[1] == "anonymous" || index("," select_arg ",", "," a[1] ",")) {
        if (a[1] !~ /^[[:alnum:]_.-]+$/) next
        count[a[1]]++
        name[++n]=a[1]
        shell[n]=(a[7] != "" ? a[7] : "비어 있음")
        uid[n]=(a[3] ~ /^[0-9]+$/ ? a[3] : "확인 불가")
        home[n]=a[6]
    }
}
END {
    if (pick=="ftp_account")
        for (i=1;i<=n;i++)
            show(name[i] " 셸 " shell[i] (count[name[i]]>1 ? ", UID " uid[i] ", 홈 " home[i] : ""))
}
pick == "ftp_list" {
    if (FILENAME==ARGV[1]) {
        split($0,a,":")
        local_user[a[1]]=1
        if (owner ~ /^-?[0-9]+$/ && a[3]==owner && a[1] ~ /^[[:alnum:]_.-]+$/) owner_name=a[1]
    } else if ($1 ~ /^[[:alnum:]_.-]+$/ && ($1=="root" || ($1 in local_user)) && !listed[$1]++) {
        show($1)
        matched++
    }
}
END {
    if (pick=="ftp_list") {
        if (!matched) print "일치 없음"
        print "로컬 소유자 " (owner_name!="" ? owner_name : "확인 불가")
    }
}
pick == "snmp_start" && !/^[[:space:]]*#/ && /(^|[[:space:]\/])snmpd([[:space:]]|$)/ {
    sub(/#.*/, "")
    gsub(/["']/, "")
    for (i=1;i<NF;i++)
        if (($i=="-c" && $(i+1) ~ /^\/[[:alnum:]_.\/-]+$/) ||
            ($i=="-v" && $(i+1) ~ /^(1|2c?|3)$/)) show("snmpd " $i " " $(i+1))
}
function address(x) {
    return (x ~ /^[0-9a-fA-F.:\/]+$/ || x=="default" || x=="*") ? x : "확인 불가"
}
function snmp_scope(pos) {
    if ($pos=="-V" && $(pos+1) ~ /^[[:alnum:]_.-]+$/) return " 뷰 " $(pos+1)
    if ($pos ~ /^\.?[0-9]+(\.[0-9]+)*$/) return " OID " $pos
    return ""
}
# 인용된 이름과 이스케이프를 포함한 필드는 한 칸으로 치환한다.
# 경계가 불명확한 경우에는 뒤의 필드 위치를 추측하지 않는다.
function snmp_fields(line,    i,ch,q,word,masked,out) {
    for (i=1;i<=length(line);i++) {
        ch=substr(line,i,1)
        if (ch=="\\") {
            if (++i>length(line)) return ""
            masked=1
        } else if (q!="") {
            if (ch==q) q=""
        } else if (ch=="\"" || ch=="\047") {
            q=ch
            masked=1
        } else if (ch=="#") break
        else if (ch ~ /[[:space:]]/) {
            if (masked || word!="") out=out (masked ? "?" : word) " "
            word=""
            masked=0
        } else word=word ch
    }
    if (q!="") return ""
    return out (masked ? "?" : word)
}
pick == "snmp" {
    d=tolower($1)
    if (d ~ /^((ro|rw)community6?|com2sec6?|community|(ro|rw)user)$/ || d ~ /^(get|set)-community-name/) {
        $0=snmp_fields($0)
        if (NF<2) { print NR "행 확인 불가"; next }
    } else sub(/#.*/, "")
    if (d ~ /^(ro|rw)community6?$/) {
        k=($3=="-V" ? 3 : 4)
        src=($3=="" || k==3 ? "기본값" : address($3))
        scope=snmp_scope(k)
        if (NF>=k && scope=="") { print NR "행 확인 불가"; next }
        show(NR "행 " substr(d,1,2) " 출발지 " src scope)
    } else if (d ~ /^com2sec6?$/) {
        k=($2=="-Cn" ? 5 : 3)
        if (NF==k+1) show(NR "행 출발지 " address($k))
        else print NR "행 확인 불가"
    } else if (d=="community") {
        k=(select_arg=="aixv3" ? 5 : 3)
        perm=(k==3 && tolower($5) ~ /^(readonly|readwrite|readwriteall|none|read-only|read-write)$/ ? " " $5 : "")
        show(NR "행 출발지 " address($k) " 마스크 " address($(k+1)) perm)
    } else if (d ~ /^(get|set)-community-name/) {
        src="별도 지정 없음"
        if (match(tolower($0),/[[:space:]]ip:[[:space:]]*/)) {
            split(substr($0,RSTART+RLENGTH), ips, /[[:space:]]+/)
            src=address(ips[1])
        }
        show(NR "행 " substr(d,1,3) " 출발지 " src)
    } else if (d ~ /^(ro|rw)user$/) {
        has_level=($3 ~ /^(noauth|auth|priv)$/)
        k=(has_level ? 4 : 3)
        scope=snmp_scope(k)
        if (NF>=k && scope=="") { print NR "행 확인 불가"; next }
        show(NR "행 " d " " (has_level ? $3 : "기본 수준") scope)
    } else if (d ~ /^(view|vacm_view|group|vacm_group|access|vacm_access)$/ &&
               (NF<3 || (d ~ /view$/ && NF<4) || (d ~ /access$/ && NF<8))) {
        print NR "행 확인 불가"
    } else if (d ~ /^(view|vacm_view)$/ && NF>=4) {
        show(NR "행 뷰 " $2 " " $3 " " $4)
    } else if (d ~ /^(group|vacm_group)$/ && NF>=3) {
        show(NR "행 그룹 " $2 " 모델 " $3)
    } else if (d ~ /^(access|vacm_access)$/ && NF>=8) {
        show(NR "행 그룹 " $2 " 읽기 뷰 " $7 " 쓰기 뷰 " $8)
    }
}
pick == "text" && NF {
    if (++excerpt > 8) { print "(이하 생략)"; exit }
    if ($0 ~ /^[^:]+:[^:]*:[0-9]*:[0-9]*:/ || /-----BEGIN .*PRIVATE KEY/) { print "민감한 값 생략"; exit }
    show($0)
}
pick == "greeting" {
    if (greeting!="" && /^[[:space:]]/) { greeting=greeting " " $0; next }
    if (greeting!="") show(greeting)
    greeting=(tolower($0) ~ /^o[[:space:]]+smtpgreetingmessage[[:space:]]*=/ ? $0 : "")
}
END { if (greeting!="") show(greeting) }
pick == "herald" && tolower($0) ~ /^[[:space:]]*herald[[:space:]]*=/ { show($0) }
pick == "banner" && tolower($0) ~ /^[[:space:]]*banner[[:space:]]*=/ { show($0) }
pick == "ssh" && tolower($1)=="banner" { show($0) }
pick == "telnet" && $1 ~ /^telnet(\/tcp6?)?$/ { show($0) }
# action의 시작과 끝 모두 인용부호·이스케이프·주석 밖에서만 찾는다.
# 인수는 출력하지 않고 최상위 type의 모듈명만 보존한다.
function action_fields(line,    i,ch,pair,rest) {
    if (!action_depth) action_quote=""
    for (i=1;i<=length(line);i++) {
        ch=substr(line,i,1)
        pair=substr(line,i,2)
        if (action_comment) {
            if (pair=="*/") { action_comment=0; i++ }
            continue
        }
        if (ch=="\\") { i++; continue }
        if (action_quote!="") {
            if (ch==action_quote) action_quote=""
            continue
        }
        if (pair=="/*") { action_comment=1; i++; continue }
        if (ch=="#") break
        if (!action_depth) {
            if (ch=="\"" || ch=="\047") { action_quote=ch; continue }
            if (ch=="a" && (i==1 || substr(line,i-1,1) ~ /[[:space:]{;]/ ||
                            (i>=3 && substr(line,i-2,2)=="*/")) &&
                match(substr(line,i),/^action[[:space:]]*\(/)) {
                action_start=first_line
                action_module="action"
                action_type=0
                action_depth=1
                i+=RLENGTH-1
            }
            continue
        }
        if (action_type && ch !~ /[[:space:]]/) {
            if (action_type==1 && ch=="=") { action_type=2; continue }
            if (action_type==2) {
                rest=substr(line,i)
                if (match(rest,/^["']?om[[:alnum:]_]+/)) {
                    action_module=substr(rest,1,RLENGTH)
                    sub(/^["']/,"",action_module)
                }
            }
            action_type=0
        }
        if (ch=="\"" || ch=="\047") { action_quote=ch; continue }
        if (ch=="(") action_depth++
        else if (ch==")") {
            if (--action_depth==0) return 1
        } else if (action_depth==1 && substr(line,i,4)=="type" &&
                   (i==1 || substr(line,i-1,1) ~ /[([:space:]]/)) {
            action_type=1
            i+=3
        }
    }
    return (action_depth>0)
}
pick == "syslog" {
    if (!sys_start) sys_start=NR
    if (sub(/\\[[:space:]]*$/, "")) { sys_part=sys_part $0; next }
    $0=sys_part $0
    sys_part=""
    first_line=sys_start
    sys_start=0
    if (!action_depth && !action_comment && /^[[:space:]]*([#;]|$)/) next
    lower=tolower($0)
    if ((action_depth || action_comment || index(lower,"action") || index(lower,"/*")) && action_fields(lower)) {
        if (!action_depth) print action_start "행 " action_module " (인자 생략)"
        next
    }
    if (action_comment) next
    if (match(lower,/:om[[:alnum:]_]+:/)) {
        print first_line "행 " substr(lower,RSTART+1,RLENGTH-2) " (인자 생략)"
        next
    }
    if ($0 ~ /[[:space:]]>/) { print first_line "행 ommysql (인자 생략)"; next }
    if ($0 ~ /[[:space:]](\||\^)|@@?[^[:space:]]+@/ || tolower($0) ~ /omprog|:omusrmsg:|privatekey|sasl|authpass|pwd[[:space:]]*=/)
        print first_line "행 민감한 대상 또는 실행 인자 생략"
    else show(first_line "행 " $0)
}
END {
    if (action_depth) print action_start "행 " action_module " (인자 생략)"
    else if (sys_start) print sys_start "행 확인 불가 (미완성 연속 행)"
}
pick == "publisher" && $1 ~ /^[[:alnum:]_.-]+$/ && $NF ~ /^(https?|file):\/\// {
    url=$NF
    sub(/[?#].*/, "",url)
    sub(/\/\/[^\/]*@/, "//", url)
    show($1 " " url)
}
pick == "latest" && $1 ~ /^pkg:\/\/[[:alnum:]_.-]*\/entire@[0-9][[:alnum:].,:_-]*$/ { print $1 }
