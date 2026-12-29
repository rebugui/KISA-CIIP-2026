#!/bin/bash

process_item_json() {
    local operation="$1" path="$2" directory="$3"
    shift 3
    [[ -r "$path" && -f "$path" ]] || return 1
    LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$path" 2>/dev/null | wc -c >/dev/null || return 1
    CIIP_ARGV_DIR="$directory" CIIP_ITEM_IDS="$*" LC_ALL=C awk -v operation="$operation" '
        function fail() { exit 1 }
        function space() { while (substr(input, pos, 1) ~ /^[ \t\r\n]$/) pos++ }
        function take(char) {
            space()
            if (substr(input, pos, 1) != char) return 0
            pos++
            return 1
        }
        function hex4(    i, digit, value) {
            for (i = 0; i < 4; i++) {
                digit = index("0123456789abcdef", tolower(substr(input, pos++, 1))) - 1
                if (digit < 0 || pos > length(input) + 1) fail()
                value = 16 * value + digit
            }
            return value
        }
        function utf8(n) {
            if (n < 128) return sprintf("%c", n)
            if (n < 2048) return sprintf("%c%c", 192 + int(n / 64), 128 + n % 64)
            if (n < 65536) return sprintf("%c%c%c", 224 + int(n / 4096), 128 + int(n / 64) % 64, 128 + n % 64)
            return sprintf("%c%c%c%c", 240 + int(n / 262144), 128 + int(n / 4096) % 64, 128 + int(n / 64) % 64, 128 + n % 64)
        }
        function string(    c, value, n, low, escaped) {
            if (!take("\"")) fail()
            while (pos <= length(input)) {
                c = substr(input, pos++, 1)
                if (c == "\"") return value
                if (c ~ /[[:cntrl:]]/ && c != "\177") fail()
                if (c == "\\") {
                    escaped = substr(input, pos++, 1)
                    if (escaped == "u") {
                        n = hex4()
                        if (n >= 55296 && n <= 56319) {
                            if (substr(input, pos, 2) != "\\u") fail()
                            pos += 2
                            low = hex4()
                            if (low < 56320 || low > 57343) fail()
                            n = 65536 + (n - 55296) * 1024 + low - 56320
                        }
                        if ((!n && operation == "arguments") || (n >= 56320 && n <= 57343)) fail()
                        c = utf8(n)
                    } else if (escaped in escapes) c = escapes[escaped]
                    else fail()
                }
                value = value c
            }
            fail()
        }
        # Validate structural and typed verdict fields before retaining the original JSON.
        function json_value(depth, field,    ch, key, scalar, group, closing, k, keys, start) {
            space()
            if (depth > 128) fail()
            ch = substr(input, pos, 1)
            if (ch == "{" || ch == "[") {
                group = ch == "{"
                closing = group ? "}" : "]"
                pos++

                space()
                if (!take(closing)) {
                    do {
                        if (group) {
                            space()
                            key = string()

                            if ((key in keys) || !take(":")) fail()
                            keys[key] = 1

                        }
                        if (depth == 0 && group) k = key
                        else if (depth == 1 && group && field == "inspection" && (key == "status" || key == "summary")) k = "inspection." key
                        else k = ""

                        json_value(depth+1, k)

                        if (!take(",")) break

                    } while (1)
                    if (!take(closing)) fail()
                }

                return
            }
            if (ch == "\"") {
                scalar = string()
                if (depth == 2 && field == "inspection.summary") summary = scalar
                if (depth == 1 && field == "item_id") actual_id = scalar
                if (depth == 1 && field == "final_result") verdict = scalar
                if (depth == 2 && field == "inspection.status") status = scalar
            } else {
                if (!match(substr(input, pos), /^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([Ee][+-]?[0-9]+)?)/)) fail()
                pos += RLENGTH
            }

        }
        BEGIN {
            split(ENVIRON["CIIP_ITEM_IDS"], items, " ")
            for (i in items) allowed[items[i]] = 1
            escapes["\""] = "\""; escapes["\\"] = "\\"; escapes["/"] = "/"
            escapes["b"] = "\b"; escapes["f"] = "\f"; escapes["n"] = "\n"
            escapes["r"] = "\r"; escapes["t"] = "\t"
        }
        { input = input $0 "\n" }
        END {
            pos = 1
            if (operation == "record" || operation == "validate") {
                space()
                if (substr(input, pos, 1) != "{") { json_value(0, ""); space(); if (pos <= length(input)) fail(); exit 2 }
                json_value(0, "")
                space()
                if (pos <= length(input)) fail()
                if (actual_id != ENVIRON["CIIP_ITEM_IDS"]) exit 2
                expected["GOOD"] = "양호"; expected["VULNERABLE"] = "취약"
                expected["MANUAL"] = "수동진단"; expected["N/A"] = "N/A"
                if (!(verdict in expected)) exit 3
                if (status != expected[verdict]) exit 4
                if (operation == "validate") exit
                print verdict > (ENVIRON["CIIP_ARGV_DIR"] "/verdict")
                print summary > (ENVIRON["CIIP_ARGV_DIR"] "/detail")
                exit
            }
            if (!take("{")) fail()
            if (!take("}")) {
                do {
                    id = string()
                    if (!(id in allowed) || seen[id]++ || !take(":") || !take("[")) fail()
                    if (!take("]")) {
                        output = ENVIRON["CIIP_ARGV_DIR"] "/" id
                        do {
                            value = string()
                            printf "%s%c", value, 0 > output
                        } while (take(","))
                        if (close(output) != 0 || !take("]")) fail()
                    }
                } while (take(","))
                if (!take("}")) fail()
            }
            space()
            if (pos <= length(input)) fail()
        }
    ' < "$path"
}


# Publish only complete UTF-8 inspection records with the expected ID and verdict.
write_inspection_json() (
    local path="$1" item_id="$2" temporary cleanup
    temporary=$(mktemp "$TMPDIR/inspection.XXXXXX") || return 1
    # Bash 3.2 can unwind local variables before the EXIT trap on an error.
    printf -v cleanup 'rm -f -- %q' "$temporary"
    trap "$cleanup" EXIT
    printf '%s\n' "$3" > "$temporary" || return 1
    if ! process_item_json validate "$temporary" "" "$item_id"; then
        printf 'JSON 유효성 검증 실패: %s\n' "$path" >&2
        return 1
    fi
    ciip_write_new_report "$path" < "$temporary"
)
