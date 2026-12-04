# Read canonical named-checkconf output. Treat complex ACLs as needing review.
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
$1 == "plugin" { review++ }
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
        if (views > 1) restricted_view[block[depth]] = 1
    } else if ((depth == 1 || kind == "view") && $1 == "zone") {
        scope[depth] = "zone"
        block[depth] = "zone:" ++zones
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
                if (!effective || effective == "none") forwarding_blocked++
                else if (effective == "any") forwarding_allowed++
                else forwarding_review++
            } else if (key_policy[id]) keys++
            else {
                effective = effective_policy(i, "allow-update")
                if (effective == "any" && !restricted_view[inherited[i]]) broad++
                else if (!effective || effective == "none") blocked++
                else primary_review++
            }
            continue
        }
        effective = effective_policy(i, "allow-transfer")
        if (effective == "any" && !restricted_view[inherited[i]]) broad++
        else if (effective == "none") blocked++
        else review++
    }
    if (mode == "update")
        print broad+0, blocked+0, keys+0, primary_review+0, forwarding_allowed+0, forwarding_blocked+0, forwarding_review+0, review+0
    else print broad+0, blocked+0, review+0
}
