#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

audit_unix_nis_evidence() {
    local platform="$1" etc="$2" result file variable
    local running=0 nisplus=0 native_running=0 configured=0 unknown=0
    local nis='ypbind|ypserv|(rpc[.])?yp(passwdd|xfrd|updated)'
    local pair='^([0-9]+):([0-9]+)$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="NIS 실행 상태 또는 구성 범위를 모두 확인할 수 없습니다."
    command_executed="NIS 데몬, 이름 서비스 설정 및 플랫폼별 서비스 관리 상태 조회"

    if result=$(LC_ALL=C ps -e -o comm 2>/dev/null | awk -v names="$nis" '
        NR > 1 && NF {
            seen++
            name=$1
            sub(/^.*\//, "", name)
            if (name ~ ("^(" names ")$")) active++
            if (name == "rpc.nisd" || name == "nisd") plus++
        }
        END { if (!seen) exit 1; printf "%d:%d", active, plus }
    ') && [[ "$result" =~ $pair ]]; then
        running="${BASH_REMATCH[1]}"
        nisplus="${BASH_REMATCH[2]}"
    else
        unknown=$((unknown + 1))
    fi

    file="$etc/nsswitch.conf"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(awk '
            { sub(/#.*/, ""); gsub(/\[[^]]*\]/, "") }
            /^[[:space:]]*[^[:space:]:]+[[:space:]]*:/ {
                sub(/^[^:]*:/, "")
                for (i=1; i<=NF; i++) if ($i == "nis") count++
            }
            END { print count+0 }
        ' "$file" 2>/dev/null); then
            configured=$((configured + result))
        else
            unknown=$((unknown + 1))
        fi
    fi
    file="$etc/yp.conf"
    if [[ -e "$file" || -L "$file" ]]; then
        if [[ -f "$file" ]] && result=$(awk '{ sub(/#.*/, "") } NF { count++ } END { print count+0 }' "$file" 2>/dev/null); then
            configured=$((configured + result))
        else
            unknown=$((unknown + 1))
        fi
    fi

    case "$platform" in
        AIX)
            if result=$(LC_ALL=C lssrc -g yp 2>/dev/null | awk -v names="$nis" '
                $1 ~ ("^(" names ")$") && $2 == "yp" {
                    if ($NF == "active") active++
                    else if ($NF != "inoperative") unknown++
                    seen++
                }
                END { if (!seen) exit 1; printf "%d:%d", active, unknown }
            ') && [[ "$result" =~ $pair ]]; then
                native_running="${BASH_REMATCH[1]}"
                unknown=$((unknown + BASH_REMATCH[2]))
            else
                unknown=$((unknown + 1))
            fi
            ;;
        HP-UX)
            local found=false
            for file in "$etc/rc.config.d/namesvrs" "$etc/rc.config.d/namesrvs"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ ! -f "$file" ]]; then
                    unknown=$((unknown + 1))
                    continue
                fi
                for variable in NIS_CLIENT NIS_MASTER_SERVER NIS_SLAVE_SERVER; do
                    if result=$(read_unix_startup_switch "$file" "$variable"); then
                        case "$result" in
                            enabled) configured=$((configured + 1)); found=true ;;
                            disabled) found=true ;;
                            unknown) unknown=$((unknown + 1)) ;;
                        esac
                    else
                        unknown=$((unknown + 1))
                    fi
                done
            done
            [[ "$found" == true ]] || unknown=$((unknown + 1))
            ;;
        Solaris)
            if result=$(LC_ALL=C svcs -a -H -o state,fmri 2>/dev/null | awk '
                $2 ~ /^svc:\// { seen++ }
                $2 ~ /^svc:\/network\/nis\/(client|server)(:|$)/ {
                    if ($1 == "online" || $1 == "degraded") active++
                    else if ($1 != "disabled") uncertain++
                }
                END { if (!seen) exit 1; printf "%d:%d", active, uncertain }
            ') && [[ "$result" =~ $pair ]]; then
                native_running="${BASH_REMATCH[1]}"
                configured=$((configured + BASH_REMATCH[2]))
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    command_result="NIS 데몬 ${running}개, 서비스 활성 상태 ${native_running}건, NIS+ 데몬 ${nisplus}개, NIS 구성 또는 상태 확인 필요 ${configured}건, 조회 불가 ${unknown}건"
    if (( running + native_running > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="NIS 데몬 또는 서비스의 실행 근거가 확인됐습니다."
    elif (( configured == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 NIS 실행 또는 활성 설정을 찾지 못했습니다."
    elif (( configured > 0 )); then
        inspection_summary="NIS 기동 또는 클라이언트 설정이 있습니다. 실제 사용 여부를 확인하세요."
    fi
}
