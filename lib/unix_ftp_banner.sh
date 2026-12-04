#!/bin/bash

audit_unix_ftp_banner() {
    local platform="$1" etc="$2" catalog="${3-}" file result kind path
    local inline files usable standard disabled custom uncertain terse host version
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실행 중인 FTP 서비스의 최초 접속 응답에서 제품명·버전·시스템 정보가 노출되는지 확인하세요."
    command_executed="FTP 기본 설정과 배너 참조 파일 메타데이터 조회"
    command_result=""

    for file in "$etc/vsftpd.conf" "$etc/vsftpd/vsftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*ftpd_banner[[:space:]]*=[[:space:]]*[^[:space:]]/ { print "inline" }
            /^[[:space:]]*banner_file[[:space:]]*=[[:space:]]*[^[:space:]]/ {
                sub(/^[^=]*=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                print "file " $0
            }
        ' "$file" 2>/dev/null); then
            inline=0 files=0 usable=0
            while IFS=' ' read -r kind path; do
                case "$kind" in
                    inline) inline=$((inline + 1)) ;;
                    file)
                        files=$((files + 1))
                        if [[ "$path" == /* && -f "$path" && -r "$path" && -s "$path" ]]; then
                            usable=$((usable + 1))
                        fi
                        ;;
                esac
            done <<< "$result"
            command_result+="vsftpd 직접 배너 ${inline}건, 배너 파일 지정 ${files}건, 읽을 수 있는 파일 ${usable}건"$'\n'
        else
            command_result+="vsftpd 설정 조회 불가"$'\n'
        fi
    done

    for file in "$etc/proftpd.conf" "$etc/proftpd/proftpd.conf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
            tolower($1) == "serverident" {
                mode=tolower($2)
                if (mode == "off") disabled++
                else if (mode == "on" && ($3 == "" || $3 ~ /^#/)) standard++
                else if (mode == "on") custom++
                else unknown++
            }
            END { print standard+0, disabled+0, custom+0, unknown+0 }
        ' "$file" 2>/dev/null); then
            read -r standard disabled custom uncertain <<< "$result"
            command_result+="ProFTPD ServerIdent 기본 On ${standard}건, Off ${disabled}건, 사용자 지정 On ${custom}건, 추가 확인 ${uncertain}건"$'\n'
        else
            command_result+="ProFTPD 설정 조회 불가"$'\n'
        fi
    done

    case "$platform" in
        AIX)
            file="$etc/ftpaccess.ctl"
            if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
                tolower($0) ~ /^[[:space:]]*herald[[:space:]]*:/ { count++ }
                END { print count+0 }
            ' "$file" 2>/dev/null); then
                command_result+="AIX herald 선언 ${result}건"$'\n'
            fi
            if [[ -f "$catalog" ]] && result=$(LC_ALL=C dspcat -g "$catalog" 2>/dev/null | awk '
                index($0, "FTP server (%s) ready.") { count++ }
                END { print count+0 }
            '); then
                command_result+="AIX FTP 카탈로그 기본 템플릿 ${result}건"$'\n'
            else
                command_result+="AIX FTP 카탈로그 조회 불가"$'\n'
            fi
            ;;
        HP-UX|Solaris)
            for file in "$etc/ftpd/ftpaccess" "$etc/ftpaccess"; do
                [[ -e "$file" || -L "$file" ]] || continue
                if [[ -f "$file" ]] && result=$(LC_ALL=C awk '
                    tolower($1) == "greeting" && tolower($2) == "terse" { terse++ }
                    tolower($1) == "suppresshostname" && tolower($2) == "yes" { host++ }
                    tolower($1) == "suppressversion" && tolower($2) == "yes" { version++ }
                    tolower($1) == "banner" && $2 !~ /^(#|$)/ { banner++ }
                    END { print terse+0, host+0, version+0, banner+0 }
                ' "$file" 2>/dev/null); then
                    read -r terse host version files <<< "$result"
                    command_result+="FTP greeting terse ${terse}건, 호스트명 숨김 ${host}건, 버전 숨김 ${version}건, 배너 파일 지정 ${files}건"$'\n'
                else
                    command_result+="ftpaccess 설정 조회 불가"$'\n'
                fi
            done
            if [[ "$platform" == Solaris && -f "$etc/default/ftpd" ]] &&
               result=$(LC_ALL=C awk '
                   /^[[:space:]]*BANNER[[:space:]]*=/ { count++ }
                   END { print count+0 }
               ' "$etc/default/ftpd" 2>/dev/null); then
                command_result+="Solaris BANNER 선언 ${result}건"$'\n'
            fi
            ;;
    esac

    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 FTP 배너 설정을 확인하지 못했습니다.}"
}
