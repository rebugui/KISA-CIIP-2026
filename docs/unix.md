# Unix 권한·시각·로그 점검

명령은 저장소 루트를 기준으로 합니다. 제품 폴더에서 실행하는 예시는 해당 폴더로 먼저 이동하세요.

#### Linux 권한·시각·로깅 검증

로컬 Docker에서 Debian 12, Ubuntu 22.04, Rocky Linux 9.9, Red Hat UBI 9의 Unix 진단을 환경별 67개씩 실행했습니다. JSON 결과에서 항목 누락, 중복, 실행 오류가 없음을 확인했습니다.

Solaris `U-07`의 자동 판정에는 `CIIP_UNIX_APPROVED_LOCAL_ACCOUNTS`에 지정한 기관 승인 파일이 필요합니다. 시스템 서비스 계정을 포함한 업무상 필요한 로컬 계정을 한 줄에 하나씩 기록합니다. `last`에서 확인한 계정 수는 검토 증적이며 디렉터리 서비스 계정의 필요 여부는 해당 서비스에서 확인합니다.

AIX·Debian·HP-UX·RedHat·Solaris의 `U-27`은 `/etc/hosts.equiv`와 로컬 계정의 `.rhosts`를 확인합니다. rlogin·rsh·rexec 서비스 사용 여부를 확인한 경우 `CIIP_R_COMMAND_SERVICE_STATE`에 `ACTIVE` 또는 `INACTIVE`를 지정합니다. 신뢰 파일의 위반 사항이 있고 서비스 상태를 확인하지 못했으면 수동진단으로 보고합니다.

Debian과 RedHat의 `U-25`는 기본적으로 루트 파일 시스템에서 기타 사용자 쓰기가 가능한 파일과 디렉터리를 집계합니다. 일괄 진단에서 별도 마운트도 확인하려면 `bash ./01.Unix서버_Debian_run_all.sh --u25-roots /home /var`처럼 마운트의 절대 경로를 전달합니다. 루트 파일 시스템은 자동으로 포함됩니다. 개별 진단에서는 `bash U25_check.sh / /home /var`처럼 모든 검색 루트를 직접 지정합니다.

`U-23`도 같은 방식으로 검색 루트를 받습니다. 검색 범위의 일반 파일에 설정된 SUID·SGID·sticky 비트를 각각 집계하고, 발견 시 기관 승인 목록과 대조하도록 수동진단으로 보고합니다.

Red Hat 계열의 `U-45`는 `CIIP_REDHAT_APPROVED_MTA_VERSIONS`로 기관 승인 목록을 받습니다. 패키지별 허용 값을 `postfix=2:3.5.25-3.el9_8`처럼 한 줄씩 지정합니다. 날짜나 주석 없이 RPM의 epoch·버전·릴리스를 사용합니다. 승인 목록에서 발견되지 않은 설치 버전은 취약으로 보고합니다.

AIX·HP-UX·Solaris의 `U-45`는 선택적으로 `CIIP_UNIX_APPROVED_MTA_VERSIONS`에 기관 승인 파일의 경로를 받습니다. 빈 줄 외에는 `플랫폼:패키지=버전` 형식으로 작성합니다. 예를 들어 AIX의 시험용 형식은 `AIX:bos.net.tcp.sendmail=7.3.2.1`입니다. 패키지에 허용 버전이 여러 개면 한 줄씩 지정합니다. 해당 패키지의 승인 버전과 설치 버전이 다를 때 취약으로 보고합니다. 실행 파일과 공급사 패치 수준은 수동으로 대조합니다.

Debian과 RedHat의 `U-06`에서 가이드의 root 전용 예외를 적용하려면 운영자가 외부 계정을 포함해 일반 사용자가 없는지 확인한 뒤 `CIIP_UNIX_SU_ROOT_ONLY=1`을 지정합니다. 로컬에 root 외 대화형 계정이 확인되면 이 예외를 적용하지 않습니다.

AIX·Debian·HP-UX·RedHat·Solaris의 BIND `U-50/51`은 기본 설정 경로 또는 `CIIP_BIND_CONFIG`로 지정한 절대 경로를 `named-checkconf`로 읽습니다. `U-50`은 영역, view, 전역 순으로 전송 정책을 대조하며 보조 서버 ACL, 포트·전송 방식 조건, 선택 조건이 있는 뷰는 수동진단으로 남깁니다. AIX·HP-UX·Solaris의 `U-51`은 주 영역 업데이트와 보조 영역 전달 설정을 별도로 보고합니다. 이들 플랫폼의 두 항목에서 `named-checkconf -c -p -x`가 지원되지 않는 경우 설정 조회는 수동진단입니다.

| 항목 | 실환경에서 확인한 조건 |
| --- | --- |
| U-63 | Debian 12와 UBI 9에서 `/etc/sudoers`가 `root` 소유의 `0440`이면 양호. 그룹 쓰기가 가능한 `0660` 또는 다른 UID 소유이면 취약 |
| U-65 | Debian 12와 Rocky Linux 9에서 외부 네트워크가 차단된 상태로 Chrony를 실행. 데몬 1개와 선택된 네트워크 소스 0개를 기록. 표준 설정 파일의 소스는 실행 중인 데몬에 적용됐는지 별도 확인 |
| U-66 | Rocky Linux 9.9와 Debian 12에서 실제 rsyslog 기록을 확인. Debian에서는 데몬 종료 후에도 기존 로그 파일이 별도 증적으로 표시됨. 로그 내용은 수집하지 않으며 기관 로깅 정책과의 대조는 수동진단 |
| U-67 | Debian 12에서 `root` 소유의 `0640` 로그는 양호. `0664` 또는 다른 UID 소유 로그는 취약. 로그 디렉터리가 비어 있거나, 권한 위반 없이 대상이 없는 심볼릭 링크가 발견되면 수동진단 |
