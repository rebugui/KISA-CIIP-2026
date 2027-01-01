# 선택한 줄을 원문 그대로 출력한다. 제어 문자만 공백으로 바꾼다.
function show(s) {
    gsub(/[[:cntrl:]]/, " ", s)
    print s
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
pick == "su_group" && NF && !/^[[:space:]]*[#+-]/ {
    split($0, fields, ":")
    gid=fields[3]
    if (gid ~ /^[0-9]+$/) {
        sub(/^0+/, "", gid)
        group_id[NR]="gid:" gid
        if (fields[1] == select_arg) selected[group_id[NR]]=1
    }
    if (fields[1] == select_arg) named[NR]=1
    group_row[NR]=$0
    next
}
END {
    if (pick == "su_group") {
        for (i=1; i<=NR; i++)
            if (named[i] || (group_id[i] in selected)) show(group_row[i])
    }
    if (pick == "su") {
        show("default=" (("default" in policy) ? (policy["default"] == "" ? "빈 값" : policy["default"]) : "설정 없음"))
        show("root=" (("root" in policy) ? (policy["root"] == "" ? "빈 값" : policy["root"]) : "설정 없음"))
    }
}
pick == "group" {
    split($0, fields, ":")
    if (fields[1] == select_arg && NF) show($0)
    next
}
pick == "timeout" && !/^[[:space:]]*#/ && /(^|[^[:alnum:]_])TMOUT([^[:alnum:]_]|$)/ { show($0) }
pick == "trust" && NF && $1 !~ /^#/ {
    show($0)
}
pick == "wrappers" && !/^[[:space:]]*#/ {
    if (sub(/\\[[:space:]]*$/, " ")) { part=part $0; next }
    s=part $0
    part=""
    if (s ~ /[^[:space:]]/) print s
}
END { if (pick=="wrappers" && part!="") print part "(미완성 연속 행)" }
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
pick == "anonymous" && tolower($0) ~ /^[[:space:]#;]*anonymous_enable[[:space:]]*=/ { show($0) }
pick=="anon" {
    physical=$0
    if (tolower(physical) ~ /anon/ && physical ~ /\\[[:space:]]*$/) print physical
}
pick ~ /^(anon|dfstab|exim)$/ {
    $0=continued $0
    continued=""
    if (sub(/\\[[:space:]]*$/, "")) { continued=$0; next }
}
END { if (continued!="") print "확인 불가 (미완성 연속 행)" }
pick=="anon" {
    if ($1 ~ /(^|\/)share$/ && /(^|[,[:space:]"']|-o)anon[[:space:]]*=/) show($0)
    else if (tolower(physical) ~ /anon/) print physical
}
pick == "exports" && NF && !/^[[:space:]]*#/ { show($0) }
pick == "dfstab" && $1 ~ /(^|\/)share$/ { show($0) }
pick == "sharetab" && $3=="nfs" { show($0) }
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
    if (pick=="privacy")
        for (i=1;i<=n;i++) show(lines[i])
}
pick == "relay" {
    if (tolower($0) ~ /relaying[[:space:]]+denied|promiscuous_relay/) show($0)
    if (/^Kaccess[[:space:]]/ && /\/mail\/access([.]db)?([[:space:]]|$)/) show($0)
}
pick == "access" && !/^[[:space:]]*#/ && toupper($2)=="RELAY" { show($0) }
pick == "exim" && /^[[:space:]]*((hostlist[[:space:]]+)?relay_from_hosts|((accept|deny|defer|discard|drop|require|warn)[[:space:]]+)?!?hosts)[[:space:]]*=/ { show($0) }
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
pick == "snmp_start" && !/^[[:space:]]*#/ && /(^|[[:space:]\/])snmpd([[:space:]]|$)/ { show($0) }
pick == "snmp" && !/^[[:space:]]*(#|$)/ { show(NR "행 " $0) }
pick == "text" && NF {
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
pick == "syslog" && !/^[[:space:]]*([#;]|$)/ { print NR "행 " $0 }
pick == "publisher" && $1 ~ /^[[:alnum:]_.-]+$/ && $NF ~ /^(https?|file):\/\// {
    show($1 " " $NF)
}
pick == "latest" && $1 ~ /^pkg:\/\/[[:alnum:]_.-]*\/entire@[0-9][[:alnum:].,:_-]*$/ { print $1 }
