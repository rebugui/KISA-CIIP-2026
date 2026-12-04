#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

audit_unix_nfs_server() {
    local platform="$1" nfsconf="$2"
    shift 2
    local active=0 configured=0 unknown=0 result file
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="NFS 서버 실행 상태와 기관의 서비스 승인 여부를 확인하세요."
    command_executed="NFS 서버 프로세스, 제품별 상태 및 공유 설정 조회"

    if result=$(count_unix_daemons 'nfsd|rpc[.]nfsd|mountd|rpc[.]mountd|ganesha[.]nfsd') && [[ "$result" =~ ^[0-9]+$ ]]; then
        active=$((active + result))
    else
        unknown=$((unknown + 1))
    fi

    case "$platform" in
        AIX)
            if result=$(LC_ALL=C lssrc -g nfs 2>/dev/null | awk '
                $1 ~ /^(nfsd|mountd|rpc[.]mountd)$/ {
                    if ($NF == "active") active=1
                    else if ($NF == "inoperative") inactive=1
                    else invalid=1
                }
                END {
                    if (active) print "active"
                    else if (inactive && !invalid) print "inactive"
                }
            '); then
                case "$result" in
                    active) active=$((active + 1)) ;;
                    inactive) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
        HP-UX)
            if result=$(read_unix_startup_switch "$nfsconf" NFS_SERVER); then
                case "$result" in
                    enabled) configured=$((configured + 1)) ;;
                    disabled) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
        Solaris)
            if result=$(LC_ALL=C svcs -H -o state svc:/network/nfs/server:default 2>/dev/null); then
                case "$result" in
                    online|degraded) active=$((active + 1)) ;;
                    disabled) ;;
                    offline|maintenance) configured=$((configured + 1)) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    for file in "$@"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] &&
           result="$(awk '{ sub(/#.*/, "") } /[^[:space:]]/ { count++ } END { print count+0 }' "$file" 2>/dev/null)" &&
           [[ "$result" =~ ^[0-9]+$ ]]; then
            configured=$((configured + result))
        else
            unknown=$((unknown + 1))
        fi
    done

    command_result="NFS 서버 실행 근거 ${active}건, 설정 근거 ${configured}건, 확인 불가 ${unknown}건"
    if (( active == 0 && configured == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 실행 중인 NFS 서버나 활성 공유 설정을 찾지 못했습니다."
    fi
}
