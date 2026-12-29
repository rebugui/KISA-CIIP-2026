#!/bin/bash
# Normalize a completed Windows line without stripping spaces or losing partial input at EOF.
ciip_read_input_line() {
    IFS= read -r "$1" || return 1
    printf -v "$1" '%s' "${!1%$'\r'}"
}

# 담당자 진술은 판정과 분리해 저장한다. 프롬프트는 보고서 출력과 분리한다.
ciip_read_statement() {
    local question="$1" line
    CIIP_STATEMENT=""
    CIIP_INPUT_ENDED=0
    printf '%s\n' "$question" '위 확인 사항에 대한 담당자 진술을 입력하세요. 첫 줄 Enter로 건너뛰고, 입력 후 한 줄에 . 을 쓰면 마칩니다.' >&2 || :
    while :; do
        if ! ciip_read_input_line line; then
            CIIP_INPUT_ENDED=1
            [[ -n "$line" ]] || break
        fi
        [[ "$line" == "." ]] && break
        if [[ -z "$CIIP_STATEMENT" ]]; then
            [[ -n "$line" ]] || break
            CIIP_STATEMENT="$line"
        else
            CIIP_STATEMENT="$CIIP_STATEMENT"$'\n'"$line"
        fi
    done
    return 0
}
