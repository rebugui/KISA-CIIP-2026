# Read canonical named-checkconf output. Treat complex ACLs as needing review.
# With details=1, zone names and their effective policy follow the counts.
function acl_text(value) {
    if (value == "any") return "{ any; }"
    if (value == "none") return "{ none; }"
    return value == "" ? "명시 없음" : value
}
function show(i, name, value,    owner, text) {
    if (!details) return
    owner = "zone:" i
    if (!policy[owner, name] && inherited[i]) owner = inherited[i]
    if (!policy[owner, name]) owner = "global"
    text = value == "review" ? "{ " shown[owner, name] " }" : acl_text(value)
    rows = rows "\n  - " (view_name[inherited[i]] == "" ? "" : "view " view_name[inherited[i]] " ") "zone " zone_name[i] ": " name " " text
}
function effective_policy(zone, policy_name,    result) {
    result = policy["zone:" zone, policy_name]
    if (!result && inherited[zone]) result = policy[inherited[zone], policy_name]
    if (!result) result = policy["global", policy_name]
    return result
}
/^[[:space:]]*};[[:space:]]*$/ {
    if (depth == acl_depth && acl_depth > 0) {
        if (qualified) policy[acl_owner, acl_kind] = "review"
        else policy[acl_owner, acl_kind] = acl == "any;" ? "any" : acl == "none;" ? "none" : "review"
        shown[acl_owner, acl_kind] = acl
        acl_depth = 0
    }
    delete scope[depth]
    delete block[depth]
    if (depth == 0) invalid = 1
    else depth--
    next
}
acl_depth > 0 {
    token = $0
    gsub(/[[:space:]"]/, "", token)
    acl = acl token
    if ($0 ~ /[{][[:space:]]*$/) depth++
    next
}
# "} keys {" 같은 행은 닫고 다시 열어 깊이가 같다.
/^[[:space:]]*}.*[{][[:space:]]*$/ { next }
$1 == "plugin" { review++ }
# rndc addzone으로 더한 영역은 이 출력에 나오지 않는다.
$1 == "allow-new-zones" && $2 == "yes;" {
    review++
    if (details) rows = rows "\n  - allow-new-zones yes: 실행 중 추가한 영역은 rndc로 확인 필요"
}
scope[depth] == "view" && ($1 ~ /^(match-clients|match-destinations)$/ ||
    ($1 == "match-recursive-only" && $2 == "yes;")) { restricted_view[block[depth]] = 1 }
/[{][[:space:]]*$/ {
    parent = block[depth]
    kind = scope[depth]
    depth++
    if ($1 == "catalog-zones" || $1 == "dlz" || $1 == "dyndb") review++
    if (depth == 1 && $1 == "options") {
        scope[depth] = "options"
        block[depth] = "global"
    } else if (depth == 1 && $1 == "view") {
        scope[depth] = "view"
        block[depth] = "view:" ++views
        view_name[block[depth]] = $2
        if (views > 1) restricted_view[block[depth]] = 1
    } else if ((depth == 1 || kind == "view") && $1 == "zone") {
        scope[depth] = "zone"
        block[depth] = "zone:" ++zones
        zone_name[zones] = $2
        inherited[zones] = parent
    } else if (mode == "update" && kind == "zone" && $1 == "update-policy") {
        key_policy[parent] = 1
    } else if ((kind == "options" || kind == "view" || kind == "zone") &&
               ((mode == "update" && $1 ~ /^(allow-update|allow-update-forwarding)$/) ||
                (mode != "update" && $1 == "allow-transfer"))) {
        acl_depth = depth
        qualified = (NF != 2 || $2 != "{")
        acl_owner = parent
        acl_kind = $1
        acl = ""
    }
    next
}
scope[depth] == "zone" && mode == "update" && $1 == "update-policy" { key_policy[block[depth]] = 1 }
scope[depth] == "zone" && $1 == "type" {
    zone_type[block[depth]] = $2
}
END {
    if (depth || invalid || acl_depth) exit 1
    for (i=1; i<=zones; i++) {
        id = "zone:" i
        type = zone_type[id]
        if (type ~ /^(forward|stub|static-stub|hint|redirect);$/) continue
        if (type !~ /^(primary|master|secondary|slave);$/) {
            review++
            continue
        }
        if (mode == "update") {
            if (type ~ /^(secondary|slave);$/) {
                effective = effective_policy(i, "allow-update-forwarding")
                show(i, "allow-update-forwarding", effective)
                if (!effective || effective == "none") forwarding_blocked++
                else if (effective == "any") forwarding_allowed++
                else forwarding_review++
            } else if (key_policy[id]) {
                keys++
                if (details) rows = rows "\n  - zone " zone_name[i] ": update-policy"
            }
            else {
                effective = effective_policy(i, "allow-update")
                show(i, "allow-update", effective)
                if (effective == "any" && !restricted_view[inherited[i]]) broad++
                else if (!effective || effective == "none") blocked++
                else primary_review++
            }
            continue
        }
        effective = effective_policy(i, "allow-transfer")
        show(i, "allow-transfer", effective)
        if (effective == "any" && !restricted_view[inherited[i]]) broad++
        else if (effective == "none") blocked++
        else review++
    }
    if (mode == "update")
        print broad+0, blocked+0, keys+0, primary_review+0, forwarding_allowed+0, forwarding_blocked+0, forwarding_review+0, (review+0) rows
    else print broad+0, blocked+0, (review+0) rows
}
