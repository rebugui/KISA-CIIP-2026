# 시작 파일은 실행하지 않는다. 치환 내용은 버리고 독립 인수와 대입 값을 구별한다.
function dynamic_setting(line, setting,    text, part, n, i, cmd, quoted) {
    if (line !~ /[$][(]|`|printf[ \t]+-v/) return 0
    text=line
    if (setting=="PATH" && text ~ /(^|[;&|{( \t])eval[ \t]+"?([$][(]|`)[ \t]*(echo|printf)[ \t]+.*PATH[+]?=/) return 1
    gsub(/\047[^\047]*\047/, "Q", text)
    gsub(/[$][{][A-Za-z_][A-Za-z0-9_]*[}]/, "V", text)
    gsub(/`[^`]*`/, "\034", text)
    while (gsub(/[$][(][^()]*[)]/, "\034", text)) ;
    gsub(/[$][(]|`/, "\034", text)
    # 큰따옴표 안의 공백은 인수 경계가 아니다.
    if (text ~ /"/) {
        n=split(text, quoted, /"/)
        for (i=2; i<=n; i+=2) gsub(/[ \t]/, "_", quoted[i])
        text=quoted[1]
        for (i=2; i<=n; i++) text=text "\"" quoted[i]
    }
    n=split(text, part, /[;&|{()]+/)
    for (i=1; i<=n; i++) {
        cmd=part[i]
        sub(/^[ \t]+/, "", cmd)
        while (sub(/^(then|do|else|elif|if|while|until|command|builtin|!)[ \t]+/, "", cmd)) ;
        if (setting=="TMOUT") {
            if (cmd !~ /^(export|readonly|(declare|typeset)[ \t]+-[a-zA-Z]*x[a-zA-Z]*)[ \t]/) continue
            # 이름=$(...)은 이름이 이미 정해져 있다.
            if (cmd ~ /[ \t]"?\034/ || cmd ~ /[ \t]"?TMOUT=[^ \t]*\034/) return 1
        } else {
            if (cmd ~ /^printf[ \t]+-v[ \t]+"?PATH"?([ \t]|$)/) return 1
            if (cmd ~ /^(export|declare|typeset|readonly)[ \t]/) {
                if (cmd ~ /[ \t]"?PATH[+]?=[^ \t]*\034/) return 1
            } else if (cmd ~ /^PATH[+]?=[^ \t]*\034/ && cmd !~ /^[^ \t]+[ \t]+[a-zA-Z0-9_.\/-]+([ \t]|$)/) return 1
        }
    }
    return 0
}

function variable_source(name) {
    return name ~ /^[$]([a-zA-Z_][a-zA-Z0-9_]*|[{][a-zA-Z_][a-zA-Z0-9_]*[}])$/
}

function startup_profile(file, profile) {
    return file == profile || (index(file, profile ".d/") == 1 && substr(file, length(profile)+4) ~ /^[^\/]+[.]sh$/)
}

# 한 번만 대입한 절대 경로를 이미 읽은 목록과 대조할 때만 사용한다.
function remember_literal(line, paths, counts,    pair) {
    # 복합 구문 안에서 대입한 값은 실행 여부를 확정할 수 없다.
    if (line ~ /(^|[;&| \t])(if|case|for|while|until|function|select)([ \t;]|$)|[(][ \t]*[)]|<<|&&[ \t]*$|[|][|][ \t]*$/) counts["?"]=1
    # 읽기 전용으로 선언한 이름은 뒤의 대입이 실패하므로 값을 확정하지 않는다.
    if (line ~ /(^|[;&| \t])(readonly|declare|typeset|local|unset|read)([ \t]|$)/) counts["?"]=1
    if (line ~ /^[ \t]*export[ \t]+[A-Za-z_][A-Za-z0-9_]*=[^ \t]+[ \t]*$/) sub(/^[ \t]*export[ \t]+/, "", line)
    if (!counts["?"] && line ~ /^[ \t]*[A-Za-z_][A-Za-z0-9_]*=(\/[-A-Za-z0-9_.\/]+|"\/[-A-Za-z0-9_.\/]+"|\047\/[-A-Za-z0-9_.\/]+\047)[ \t]*$/) {
        gsub(/[ \t]/, "", line)
        split(line, pair, "=")
        if (pair[2] ~ /^["\047]/) pair[2]=substr(pair[2], 2, length(pair[2])-2)
        if (++counts[pair[1]]==1) paths[pair[1]]=pair[2]
        else delete paths[pair[1]]
    } else if (line !~ /^[ \t]*(([.]|source)[ \t]|$)/ && line !~ /^[ \t]*\[[ \t]+-r[ \t]+[^ \t]+[ \t]+\][ \t]*&&[ \t]*([.]|source)[ \t]/) {
        if (line ~ /^[ \t]*[A-Za-z_][A-Za-z0-9_]*=/) {
            sub(/^[ \t]*/, "", line)
            split(line, pair, "=")
            counts[pair[1]]++
        }
        split("", paths)
    }
}
