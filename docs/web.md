# 웹 서비스 점검 입력

명령은 저장소 루트를 기준으로 합니다. 제품 폴더에서 실행하는 예시는 해당 폴더로 먼저 이동하세요.

서버 응답이나 파일 권한 조회가 오래 걸릴 수 있습니다. 중단하려면 `Ctrl+C`를 누르세요. 점검이 끝나면 `results/tmp/`에서 이번 실행의 폴더를 지웁니다. IIS PowerShell 점검은 다른 실행과 공유하는 `results/tmp/`를 남깁니다. 보고서는 `results/`에 남습니다.

## 가이드의 제품 예시와 적용 여부

가이드에 제품명이 없다는 이유만으로 점검을 제외하지 않습니다. 실제 기능, 버전, 설치 구성과 점검 목적을 대조해야 합니다. Apache·Nginx의 WEB-01/02/03/13/15/23, IIS의 WEB-01/17/23, Tomcat의 WEB-18/20/21은 기존의 제품명 기준 N/A를 폐기하고 MANUAL로 보고합니다. 이 항목들은 아직 자동 수집을 수행하지 않으며, 보고서에 필요한 확인 사항을 기록합니다. MANUAL은 취약 판정이나 실환경 검증 완료를 의미하지 않습니다.

Tomcat TLS는 앞단 프록시에서 종료되는 구성과 직접 제공되는 구성을 구분합니다. HTTP의 `redirectPort` 설정만으로 전체 경로의 HTTPS 전환을 확정하지 않습니다. 가상 디렉터리·스크립트 매핑의 존재만으로 업무상 불필요하다고 판정하지 않습니다. 설정과 운영 증적으로 적용 여부를 확인한 뒤 양호·취약·해당 없음의 근거를 남기세요.

## 점검 입력과 실행

JEUS, WebtoB, Altibase, Tibero, CUBRID의 각 제품 폴더에서 `*_run_all.sh`를 실행하면 해당 제품이 가이드에 명시된 항목의 JSON·텍스트 보고서가 생성됩니다. 전수 실행기는 Bash와 플랫폼 내부 라이브러리를 사용합니다. 개별 스크립트의 위치 인수가 필요한 경우 `CIIP_RUN_ALL_ARGUMENTS`에 항목 ID와 문자열 배열을 담은 JSON 파일을 지정합니다. 예를 들어 JEUS에서 `{"WEB-04":["/srv/app/WEB-INF/jeus-web-dd.xml"]}`을 사용합니다. 항목별 환경 변수는 각 스크립트에 전달됩니다.

JEUS의 `WEB-25`는 `JEUS_HOME`에서 설치 버전을 조회합니다. WebtoB는 `WEBTOB_HOME`(6.1), `WEBTOB6_HOME_PATH`(6.0), `WEBTOBDIR`(5)에 지정된 설치 경로를 사용합니다. `WEB-07`과 `WEB-25`에서 여러 경로가 서로 다르면, 점검 대상에 해당하는 환경변수만 지정해 실행합니다. 결과에 기록된 버전을 실제 실행 버전, 벤더 보안 권고, 정기 패치 이력과 대조합니다.

`WEB-07`은 같은 설치 경로에 관리 명령과 제품 파일이 있는 경우 기본 콘텐츠 경로를 검사합니다. JEUS는 `lib/system/bootstrap.jar`, WebtoB는 `bin/wsboot`를 확인하며, 6.1 설치 구조에서는 `bin/webtob`와 `bin/configValidator` 조합도 인식합니다. 관리 명령만 복사한 디렉터리는 수동진단으로 기록합니다.

Nginx `WEB-25`는 `nginx -v`의 버전 번호와, 패키지 관리자가 해당 실행 파일의 소유 패키지를 확인할 수 있을 때 배포판 리비전을 수집합니다. Linux에서 `CIIP_NGINX_SERVICE_PID`에 대상 Nginx의 PID를 지정하면 조회한 실행 파일과 실행 중 프로세스가 동일한 파일인지 확인합니다. 벤더 권고 적용 및 정기 패치 이력은 수동진단합니다.

Apache `WEB-25`도 Linux에서 `CIIP_APACHE_SERVICE_PID`에 대상 서버의 PID를 지정하면 조회한 실행 파일과 실행 중 프로세스의 파일을 비교합니다. 파일이 일치해도 패키지 릴리스와 배포판 보안 권고, 패치 적용 이력은 수동으로 대조합니다.

JEUS의 `WEB-04`는 실행 중인 애플리케이션의 `jeus-web-dd.xml` 사본 경로를 인수로 받습니다. 여러 애플리케이션을 점검할 때는 각 경로를 별도 인수로 전달합니다. xsltproc가 있으면 제공한 배포 서술자를 분석합니다. 없으면 입력 파일 수와 추가로 확인할 설정을 기록하고 수동진단으로 남깁니다.

JEUS의 `WEB-15`에는 적용 중인 서블릿 서술자와 `CIIP_JEUS_APPROVED_SERVLET_MAPPINGS`에 서블릿명과 URL 패턴을 탭으로 구분한 승인 목록을 전달합니다. 공통 서술자, 프래그먼트, 코드 및 애노테이션을 포함한 전체 앱의 유효 매핑과 앱별 승인을 확인한 경우에만 `CIIP_JEUS_MAPPING_SCOPE=complete`를 지정합니다.

JEUS의 `WEB-11`에는 적용 중인 내장 웹 서버의 `ws_engine.m`과 `--approved-root`를 지정합니다. 상대 문서 경로는 `--install-root`, `JEUS_WSDIR`, `JEUS_HOME/webserver` 순으로 확인한 내장 웹 서버 설치 경로에서 해석합니다.

WebtoB의 `WEB-04`는 실행 인스턴스의 WebtoB 5 `http.m` 또는 WebtoB 6 JSON·YAML 설정 사본을 인수로 받습니다. 플랫폼 폴더에 포함된 awk 판독기가 설정을 읽습니다. 앵커, 별칭, 명시 태그, 중복 키가 있거나 분석할 수 없는 설정은 수동진단으로 보고합니다.

WebtoB의 `WEB-08`과 `WEB-11`은 WebtoB 6 JSON·YAML 설정 사본을 받습니다. `WEB-08`은 업로드 한도와 별도로 검토한 다운로드 통제 상태를 `CIIP_WEBTOB_DOWNLOAD_LIMIT`으로 받습니다. 다운로드 통제에 관한 담당자 진술은 증적과 함께 수동으로 대조합니다.

WebtoB의 `WEB-10`도 JSON·YAML 설정 사본을 받습니다. `CIIP_WEBTOB_APPROVED_PROXY_ROUTES`에 `규칙명|경로|백엔드주소` 형식으로 승인 경로를 한 줄에 하나씩 지정합니다.

WebtoB의 `WEB-11`은 적용 중인 설정과 함께 `--install-root`로 대상 설치 경로를 받습니다. 인수를 생략하면 `WEBTOBDIR`(5), `WEBTOB6_HOME_PATH`(6.0), `WEBTOB_HOME`(6.1) 중 지정된 경로를 사용합니다. 서로 다른 경로가 설정되어 있다면 `--install-root`로 대상을 지정합니다.

WebtoB의 `WEB-12`와 `WEB-17`도 JSON·YAML 설정 사본을 받습니다. `WEB-17`의 `CIIP_WEBTOB_APPROVED_ALIASES`에는 별칭 이름, URL 경로, 실제 경로를 탭으로 구분해 한 줄에 하나씩 지정합니다.

WebtoB 5는 `CIIP_WEBTOB_CONFIG`와 인수를 모두 생략하면 `WEBTOBDIR/config/http.m`을 읽습니다. JEUS는 `CIIP_JEUS_SECURITY_DIR`을 생략하면 `JEUS_HOME`에 도메인이 하나일 때만 그 도메인의 `security/SYSTEM_DOMAIN`을 사용합니다. 도메인이 여러 개이거나 `domains` 아래에 열 수 없는 폴더가 있으면 직접 지정합니다.

JEUS의 `WEB-13`과 `WEB-14`는 인수를 생략하면 이 도메인의 `config/domain.xml`을 읽고, `WEB-14`는 `accounts.xml`과 두 파일이 있는 폴더도 함께 확인합니다. WebtoB 5의 `WEB-12`는 `WEBTOBDIR/config/http.m`에 적힌 모든 문서 루트에서 링크를 찾고, `WEB-14`는 이 `http.m`과 `config` 폴더의 권한을 확인합니다. `WEB-12`는 `USERDIR`, `SCRIPTLOC`, `ICONDIR`, `*DIRECTORY`처럼 문서 루트 밖의 폴더를 연결할 수 있는 설정이 있으면 그 줄을 표시하고 양호로 판정하지 않습니다. `CIIP_WEBTOB_CONFIG`로 다른 위치의 사본을 지정하면 사본의 권한이나 경로로 판정하지 않습니다.

Apache·Nginx·Tomcat·JEUS·WebtoB의 `WEB-14`에 설정 파일만 인수로 지정했을 때 그 파일이 있는 폴더에 그룹이나 기타 사용자의 쓰기 권한이 있으면 수동진단입니다. 폴더도 인수로 지정하면 폴더의 권한을 직접 판정합니다. Tomcat은 사용 중인 `conf` 폴더 바로 아래의 모든 `*.xml`을, JEUS는 서버별 `.workspace/deployed` 폴더와 그 안의 앱 폴더도 확인합니다. 스크립트가 직접 찾은 설정 경로는 그 위의 폴더도 `/`까지 확인해, 기타 사용자의 쓰기 권한이 있으면 취약입니다. 인수로 지정한 경로는 다른 곳에 둔 사본일 수 있어 같은 경우에도 수동진단입니다. 상위 폴더에 다른 계정의 쓰기 권한을 줄 수 있는 ACL이 있으면 수동진단입니다. 상위 폴더의 소유자가 root나 승인된 계정(`CIIP_*_SERVICE_UID`)이 아니면, 그 계정이 안의 설정 폴더를 바꿀 수 있으므로 수동진단입니다. sticky bit가 있는 공용 폴더에 놓인 링크의 소유자도 같은 기준으로 확인합니다. `/tmp`처럼 sticky bit가 있는 폴더의 기타 사용자 쓰기 권한과 상위 폴더의 그룹 쓰기 권한은 이 판정에 쓰지 않습니다.

WebtoB 5의 `WEB-16`, `WEB-20`, `WEB-21`, `WEB-22`는 `http.m`의 모든 `*NODE`와 `*VHOST`를 확인합니다. 설정을 모두 확인했으면 응답 자료 없이도 양호 또는 취약으로 판정합니다. 응답 자료를 함께 제출했을 때 응답에 노출이 있으면 취약이고, 응답과 설정이 다르면 수동진단입니다. `WEB-08`은 `LimitRequestBody=0`처럼 제한 없음을 명시한 설정을 취약으로 판정합니다.

WebtoB의 `WEB-20`은 TLS 리스너의 JSON·YAML 설정 사본을 플랫폼 내부 awk로 읽습니다. 인증서를 확인할 때 OpenSSL을 사용하며, 핸드셰이크를 검증할 수 없으면 수동진단으로 기록합니다. 모든 리스너가 TLS이고 인증서와 키가 지정돼 있으면 연결을 확인하지 않아도 양호입니다. 평문 리스너가 함께 있으면 모든 평문 호스트의 HTTPS 전환을 확인해야 양호입니다. 루프백 주소에서만 받는 평문 리스너는 앞단의 TLS를 확인하도록 수동진단으로 기록합니다. 핸드셰이크 정보를 지정하면 설정 포트와 일치하는 연결도 확인합니다. 설정에 가상 호스트 이름이나 별칭이 있으면 선언된 이름별로 해당 포트의 핸드셰이크를 확인합니다.

WebtoB의 `WEB-06`은 WebtoB 5 `http.m` 사본을 사용합니다. KISA의 WebtoB 예시에는 `N`이 적혀 있지만 TmaxSoft의 WebtoB 5 문서는 `UpperDirRestrict=Y`를 제한 활성화 값으로 정의합니다. `N`, 미설정, 기타 버전은 URL Rewrite 등 실제 적용 정책을 확인하도록 수동 보고합니다.

Tomcat의 `WEB-26`은 `CIIP_TOMCAT_LOG_DIR`에 지정한 실제 파일 로그 경로를 검사합니다. 파일과 디렉터리의 기타 사용자 권한을 확인합니다. 표준 출력이나 외부 수집기를 쓰면 실제 저장소 권한을 확인합니다.

Apache와 Nginx의 `WEB-26`은 각각 `CIIP_APACHE_LOG_DIR`과 `CIIP_NGINX_LOG_DIR`에 지정한 활성 파일 로그 디렉터리를 검사합니다. 로그가 표준 출력이나 외부 수집기로 전송되면 실제 저장소의 접근 권한을 수동으로 확인합니다.

Apache·Nginx·Tomcat·JEUS·WebtoB의 활성 파일 로그가 여러 디렉터리에 분산되어 있으면 `WEB26_check.sh`에 모든 절대 경로를 개별 인수로 지정합니다. 일괄 실행에서는 `CIIP_RUN_ALL_ARGUMENTS`가 가리키는 JSON에 `{"WEB-26":["/var/log/nginx","/srv/audit/nginx"]}`처럼 경로를 넣습니다. 명시한 경로가 단일 경로 환경 변수보다 우선합니다. JEUS와 WebtoB 5는 인수와 환경 변수를 모두 생략하면 설치 폴더에서 로그 폴더를 찾습니다. JEUS는 도메인의 `servers/*/logs`를 확인하며, 설정에서 바꾼 로그 경로는 알 수 없으므로 자동으로 찾은 폴더만으로는 양호로 판정하지 않습니다. WebtoB는 `log` 폴더와 `http.m`에 적힌 설치 폴더 안의 로그 폴더를 확인하고, 설치 폴더 밖이거나 폴더 이름이 로그 폴더로 보이지 않는 경로는 직접 확인할 대상으로 표시합니다. 누락되거나 파일 로그가 없는 경로는 수동 확인이 필요하며, 다른 경로에서 확인된 권한 초과는 취약으로 보고합니다.

Apache·Nginx·Tomcat·JEUS·WebtoB의 `WEB-26`은 로그 파일과 디렉터리의 소유자 및 그룹 권한을 확인합니다. root 외에 승인한 서비스 계정이나 그룹이 있으면 제품별 숫자 UID·GID를 지정합니다. 예를 들어 Tomcat은 `CIIP_TOMCAT_LOG_UID`와 `CIIP_TOMCAT_LOG_GID`를 받습니다. 접근 가능한 그룹의 승인 여부나 확장 ACL을 확인할 수 없으면 수동진단입니다. JEUS와 WebtoB는 KISA 원문 352쪽에 따라 로그 디렉터리 `750`, 파일 `640`을 초과하는 권한도 확인합니다. 예를 들어 승인된 WebtoB 그룹은 `CIIP_WEBTOB_LOG_GID`에 숫자로 지정합니다.

Tomcat의 `WEB-09`는 실행 중인 Tomcat Java 프로세스의 유효 UID를 확인합니다. `CIIP_TOMCAT_SERVICE_UID`에 승인된 숫자 UID를 지정합니다. 유효 UID 0이거나 실행 계정에 sudo 전체 명령 권한이 있으면 취약입니다. 그 밖에 승인 UID가 없거나 실제 UID와 다르면 수동진단입니다.

JEUS의 `WEB-09`는 관리 대상 서버와 WebAdmin을 제공하는 마스터 서버의 유효 UID를 함께 확인합니다. 승인된 서비스 계정의 숫자 UID를 `CIIP_JEUS_SERVICE_UID`에 지정합니다. 승인 여부와 관계없이 실행 계정에 sudo 전체 명령 권한이 있으면 취약입니다.

Apache와 Nginx의 `WEB-09`는 각각 `CIIP_APACHE_WORKER_UID`와 `CIIP_NGINX_WORKER_UID`로 승인된 전용 worker 계정의 숫자 UID를 받습니다. 유효 UID 0인 worker나 sudo 전체 명령 권한이 있는 계정의 worker는 취약입니다. 그 밖에 승인 UID가 지정되지 않았거나 일치하지 않으면 수동진단으로 보고합니다.

Nginx `WEB-14`에는 실제 보호 대상인 주요 설정 파일과 디렉터리의 절대 경로를 각각 전달합니다. `CIIP_NGINX_SERVICE_UID`와 `CIIP_NGINX_SERVICE_GID`에 승인된 소유자와 그룹의 숫자 ID를 지정합니다. 운영 설정의 include 파일을 포함해 점검 범위를 구성합니다.

Apache `WEB-14`도 보호 대상 경로를 인수로 받고 `CIIP_APACHE_SERVICE_UID`·`CIIP_APACHE_SERVICE_GID`를 사용합니다. Apache `WEB-08`은 검토한 업로드 경로별 유효 `LimitRequestBody` 값을 바이트 단위로 받고, 확인한 다운로드 정책을 `CIIP_APACHE_DOWNLOAD_LIMIT`에 지정합니다. 사용할 수 있는 값은 `LIMITED`, `DISABLED`, `UNLIMITED`입니다. 리버스 프록시 경로는 실제 요청 결과와 백엔드 정책에서 유효한 업로드 한도를 확인합니다. 시험 환경에서 각 경로에 한도와 같은 크기 및 한도를 1바이트 넘는 요청을 보내 응답을 확인합니다. 다운로드도 한도 이하와 초과 요청의 결과를 각각 기록합니다. 예를 들어 1,024바이트 제한이 확인된 경로 하나와 한도를 확인할 수 없는 경로 하나는 `CIIP_RUN_ALL_ARGUMENTS`의 JSON에 `"WEB-08": ["1024", "UNKNOWN"]`으로 지정합니다.

Tomcat `WEB-10`은 실행 중인 Tomcat의 `server.xml`과 배포 설정에 프록시 설정이 없으면 양호로 판정합니다. 자동으로 찾지 못하면 실제 `server.xml`을 전달합니다. 프록시 후보가 있으면 커넥터와 실제 프록시 경로의 승인 여부를 검토한 후 `CIIP_TOMCAT_PROXY_REVIEW`에 `APPROVED` 또는 `UNAPPROVED`를 설정합니다. `WEB-11`에는 운영에서 확인한 문서 루트들의 절대 경로를 전달하고, `CIIP_TOMCAT_APPROVED_ROOTS`에는 한 줄당 하나의 승인 루트가 적힌 파일을 지정합니다.

Tomcat `WEB-12`에는 실제 `server.xml`과 적용 대상 Context 서술자를 전달합니다. 전역·호스트·앱 범위와 링크 설정을 모두 확인했다면 `CIIP_TOMCAT_LINK_SCOPE=complete`를 설정합니다. `WEB-13`은 DB 연결을 정의한 파일을 일반 사용자가 읽을 수 있으면 취약으로 판정합니다. 자동으로 찾지 못하는 운영 서술자는 인수로 전달하고, 소유권과 웹 접근 제한 및 불필요한 스크립트 매핑을 검토한 경우 `CIIP_TOMCAT_DATA_SOURCE_ACCESS_REVIEW=RESTRICTED`를 지정합니다.

Tomcat `WEB-06`은 적용 중인 Context에 `allowLinking="true"`가 있으면 취약으로 판정합니다. 그 밖에는 상위 경로 접근 정책에 적용되는 Context 서술자를 전달하고 전체 범위를 확인한 경우 `CIIP_TOMCAT_PARENT_SCOPE=complete`를 지정합니다. `WEB-15`에는 적용 중인 `web.xml`과 앱 서술자를 전달합니다. 전체 매핑을 확인하면 `CIIP_TOMCAT_MAPPING_SCOPE=complete`를, 업무 승인 검토 결과는 `CIIP_TOMCAT_MAPPING_REVIEW`에 `APPROVED` 또는 `UNAPPROVED`로 지정합니다.

Nginx와 Tomcat의 `WEB-24`에는 실제 문서 루트와 업로드 디렉터리를 각각 `CIIP_NGINX_DOCUMENT_ROOT`·`CIIP_NGINX_UPLOAD_DIR` 또는 `CIIP_TOMCAT_DOCUMENT_ROOT`·`CIIP_TOMCAT_UPLOAD_DIR`에 절대 경로로 지정합니다. 분리된 경로에 기타 사용자 권한이 없으면 웹 경로 매핑과 ACL·그룹 권한을 수동으로 확인합니다.

Nginx `WEB-04/05/06/07/08/10/11/12/17/18/19/20`는 `nginx -T`로 기본 설정과 include 파일을 검사합니다. `WEB-10/17`에서 프록시 또는 별칭이 발견되면 업무 필요성을 확인하도록 수동진단으로 보고합니다. 서비스가 별도의 설정 파일을 사용하면 `CIIP_NGINX_CONFIG`에 해당 파일의 절대 경로를 지정합니다. 디스크의 설정이 실제 서비스에 적용되었는지는 운영 환경에서 확인합니다.

Tomcat의 `WEB-01`은 `CATALINA_BASE/conf/tomcat-users.xml` 또는 인수로 지정한 실제 XML 사용자 DB에서 관리 역할과 그룹을 확인합니다. 실행 중인 Tomcat은 관리 앱의 배포 여부와 Realm이 사용하는 사용자 DB 파일을 설정에서 찾습니다. 이 XML이 관리 계정 전체를 포함한다고 확인한 경우에만 `CIIP_TOMCAT_MANAGER_SCOPE=complete`를 지정합니다. 다른 Realm으로 관리 계정을 공급하면 해당 계정 출처를 수동으로 확인합니다.

Tomcat의 `WEB-02`는 선택한 XML 사용자 DB에서 관리 계정의 이름과 역할, 비밀번호 속성 누락을 확인합니다. `bash WEB02_check.sh tomcat-users.xml server.xml context.xml`처럼 사용자 DB 다음에 Realm 서술자를 전달하면 CredentialHandler 알고리즘 선언도 집계합니다. 실제 관리 애플리케이션에 적용되는 Realm과 비밀번호 정책은 수동으로 확인합니다.

Tomcat의 `WEB-23`에는 실제 서버 및 배포 Context 서술자 경로를 전달할 수 있습니다. 전체 범위를 확인했다면 `CIIP_TOMCAT_LDAP_SCOPE=complete`를 지정합니다. JNDIRealm을 찾으면 인증 방식과 LDAP 비밀번호 정책을 수동으로 확인합니다. LDAP 서버의 현재 기본 정책과 기존 계정에 적용된 저장 알고리즘을 함께 확인하고, 증적에는 알고리즘별 집계만 남깁니다. Tomcat 10.1.62에서 JNDIRealm의 `digest` 속성은 적용되지 않았습니다.

Tomcat의 `WEB-04`에서 배포 서술자 간 목록 설정이 다르면 적용 범위를 확인합니다. `listings`를 적지 않은 서블릿은 설치본이 Tomcat 7 이상이면 기본값인 꺼짐으로 보고, 6 이하이거나 버전을 확인하지 못하면 수동진단으로 보고합니다. 버전은 설치 폴더의 `lib/catalina.jar`와 `RELEASE-NOTES`에서 읽으며 설치 파일을 실행하지 않습니다. `CATALINA_BASE/lib/catalina.jar`가 따로 있으면 함께 읽어 낮은 버전으로 판정합니다. 이름공간이 다르거나 요소가 반복되는 등 자동으로 판독하지 못하는 서블릿 선언이 있으면 `false`가 적혀 있어도 수동진단으로 보고합니다. `WEB-18`과 `WEB-19`도 이런 서블릿 선언이 있으면 수동진단으로 보고하며(`WEB-19`는 필터 선언 포함), 초기화 매개변수의 형식은 따지지 않습니다. 실제 디렉터리 목록 응답을 수집한 경우 `bash WEB04_check.sh --listing-response marker.txt response.http`로 승인된 테스트 파일의 목록 노출을 확인할 수 있습니다.

Apache의 `WEB-04`는 모듈을 조회하고, 목록 노출을 확인할 때는 `bash WEB04_check.sh ciip-marker.txt response.http`처럼 승인된 테스트 파일 이름과 저장한 HTTP 헤더·본문을 받습니다. 테스트 파일은 운영 데이터가 없는 점검용 디렉터리에 둡니다. 모듈이 로드된 상태에서 목록 노출 증적이 없으면 포함 설정과 디렉터리별 유효 옵션을 수동으로 확인합니다.

Apache의 `WEB-18`은 조회한 설정에서 WebDAV 모듈이 로드되었는지 확인합니다. 실제 포함 설정이 적용된 HTTP 경로는 `CIIP_APACHE_DAV_HOST`, `CIIP_APACHE_DAV_PATH`, 필요하면 `CIIP_APACHE_DAV_PORT`를 지정해 루프백 OPTIONS 응답으로 확인합니다. 모듈이 로드됐고 활성 증적을 얻지 못하면 수동진단으로 보고합니다. 비표준 주 설정은 `CIIP_APACHE_CONFIG`로 지정합니다.

Tomcat의 `WEB-17`은 서버·호스트·애플리케이션의 Context 서술자에서 별도 `docBase`와 Context 경로를 집계합니다. 실행 중인 Tomcat의 배포 범위를 자동으로 찾지 못하면 실제 서술자를 인수로 전달하고 `CIIP_TOMCAT_CONTEXT_SCOPE=complete`를 지정합니다. 명시된 경로의 업무 필요성은 수동으로 확인합니다.

Tomcat의 `WEB-19`는 배포 XML의 SSI 서블릿과 필터 매핑을 확인합니다. 전체 배포 서술자를 인수로 전달하고 범위를 확인한 경우 `CIIP_TOMCAT_SSI_SCOPE=complete`를 지정합니다. 별도 appBase와 WAR의 서술자도 검토 범위에 포함합니다.

Apache의 `WEB-19`는 `-M`으로 SSI 모듈을 확인합니다. 서비스가 기본값과 다른 설정 파일을 사용하면 `CIIP_APACHE_CONFIG`에 실제 기본 설정 파일을 지정합니다. 모듈이 로드되면 적용된 디렉터리 옵션과 필터를 수동으로 확인합니다.

Apache, JEUS, WebtoB의 `WEB-24`에는 각각 `CIIP_APACHE_*`, `CIIP_JEUS_*`, `CIIP_WEBTOB_*` 접두어와 `UPLOAD_DIR`, `DOCUMENT_ROOT`를 조합해 적용 중인 두 경로를 지정합니다. 경로가 분리되어 있어도 웹 매핑과 ACL 및 그룹 접근 권한은 수동으로 확인합니다.

Apache의 `WEB-20`은 curl로 지정한 로컬 HTTPS 가상 호스트의 TLS 핸드셰이크를 확인합니다. `CIIP_HTTPS_HOST`, `CIIP_HTTPS_PORT`(기본 443), `CIIP_HTTP_LOOPBACK`(기본 127.0.0.1)을 지정합니다. 호스트를 생략하면 `CIIP_HTTP_HOST`를 사용합니다. 리스너와 가상 호스트마다 반복 실행합니다. 인증서 신뢰와 이름 일치는 별도 확인 항목입니다.

Apache·Nginx·WebtoB의 `WEB-21`은 curl을 사용해 루프백에서 지정한 가상 호스트의 HTTP 응답을 확인합니다. `CIIP_HTTP_HOST`, `CIIP_HTTP_PORT`와 상태를 변경하지 않는 `CIIP_HTTP_PATH`를 지정합니다. HTTPS 목적지가 다르면 `CIIP_HTTPS_HOST` 및 `CIIP_HTTPS_PORT`를 지정합니다. 결과는 선택한 경로에 한하며 HTTPS 목적지까지 연결하지 않습니다.

Tomcat의 `WEB-03`은 `CATALINA_BASE` 아래의 `conf/tomcat-users.xml` 권한을 확인합니다. `WEB-07`은 실행 중인 Tomcat의 `webapps`를 먼저 찾아 기본 매뉴얼과 예제를 점검하고, 찾지 못하면 `CATALINA_BASE/webapps`를 사용합니다. 설치 폴더의 `docs`와 `examples`가 남아 있으면 배포되지 않았어도 취약으로 보고합니다. 활성 Host가 다른 `appBase`를 사용하면 `CIIP_TOMCAT_WEBAPPS_DIR`로 그 경로를 지정합니다.

JEUS와 WebtoB의 실환경 검증에는 대상 버전의 설치본과 유효한 라이선스가 필요합니다. JEUS 9.1 설치본에는 체험 라이선스가 포함되며, WebtoB 5.4 체험판과 데모 라이선스는 공급사 TechNet에서 제공합니다. 설정이나 응답 증적 없이 실행하면 수동진단 결과가 생성됩니다. [JEUS 설치 안내](https://docs.tmaxsoft.com/en/jeus/9.1/getting-started-guide/chapter-installation-outline.html) [WebtoB 설치 안내](https://docs.tmaxsoft.com/en/webtob/5.4/installation-guide/chapter-installation-overview.html)

WebtoB 설정 파일을 전달하기 전에 설치 버전과 파일 형식을 확인합니다. 5.x의 `http.m` 예시는 6.1의 `webtob-config.yaml`에 그대로 적용할 수 없습니다. 제품별 실제 기동을 검증하려면 해당 버전의 공식 설치본을 사용합니다. [WebtoB 6.1 설치 준비](https://docs.tmaxsoft.com/en/webtob/6.1/installation-guide/preparing-installation.html)

### 웹서버 진단

Apache와 Nginx의 `WEB-07`은 활성 사이트의 기본 시작 페이지를 점검합니다. 설치할 때 생긴 기본 페이지와 매뉴얼이 남아 있으면 웹 주소로 열리지 않아도 취약으로 보고합니다. Nginx는 설치 폴더의 `html/index.html`, Apache는 설치 폴더의 `manual`과 패키지 매뉴얼 폴더를 확인합니다. 업무용으로 바꾼 파일은 제외하고, 기본 파일인지 확인할 수 없으면 수동진단으로 보고합니다. 수동진단이면 Apache는 `apachectl -S`, Nginx는 `nginx -T`로 활성 가상 호스트를 찾고, 해당 설정의 문서 루트와 실제 HTTP 응답을 대조하세요. Nginx에서 시작 페이지나 상위 경로가 심볼릭 링크라면 서비스 계정의 접근 권한과 `disable_symlinks`의 적용 범위도 확인하세요.

```bash
# Apache
cd 03.웹서버/Apache
bash ./03.웹서버_Apache_run_all.sh

# Nginx
cd 03.웹서버/Nginx
bash ./03.웹서버_Nginx_run_all.sh
# CIIP_RUN_ALL_ARGUMENTS에 항목 ID별 인수 배열을 담은 JSON 파일을 지정할 수 있습니다.
# 예시 {"WEB-16":["/evidence/site.headers"],"WEB-22":["--required","404","--default","404","/evidence/404.http"]}
# WEB-08은 점검 범위의 경로별 유효 업로드 설정과 검토한 다운로드 상태를 사용합니다.
# CIIP_NGINX_DOWNLOAD_LIMIT=LIMITED bash WEB08_check.sh DEFAULT 8m
# WEB-11은 승인 경로를 한 줄에 하나씩 기록하고 실제 문서 루트를 인수로 지정합니다.
# CIIP_NGINX_APPROVED_ROOTS=/path/to/approved-roots.txt bash WEB11_check.sh /srv/site
# WEB-16은 가상 호스트별 2xx 및 4xx/5xx 응답 헤더 원문을 대조합니다.
# bash WEB16_check.sh site-a.headers site-b.headers
# WEB-22 응답 대조에는 승인 HTML 및 HTTP 응답 원문이 필요합니다.
# 분할 전송이나 압축이 적용된 응답은 아래처럼 다시 수집하고, 같은 가상 호스트의 오류 화면인지 확인합니다.
# curl --noproxy site.example --http1.0 -sS -i -H 'Accept-Encoding: identity' \
#   --resolve site.example:80:127.0.0.1 \
#   http://site.example/known-missing > response-404.http
# bash WEB22_check.sh --case 404 approved-404.html response-404.http --case 500 approved-500.html response-500.http

# Tomcat
cd 03.웹서버/Tomcat
bash ./03.웹서버_Tomcat_run_all.sh
# WEB-16과 WEB-22는 실제 응답 증적을 전달해 판정합니다.
# 실행 중인 모든 앱의 404·500 오류 페이지가 정적 파일이고 서버 정보가 없으면 WEB-22는 증적 없이도 양호입니다.
# bash WEB16_check.sh site.headers
# bash WEB22_check.sh --case 404 approved-404.html response-404.http --case 500 approved-500.html response-500.http
# 애플리케이션이 여러 개면 앱마다 묶음을 지정합니다. 하나라도 빠지면 양호가 되지 않습니다.
# bash WEB22_check.sh --required 404 --app ROOT --case 404 approved.html root-404.http \
#   --app manager --case 404 approved.html manager-404.http
```

Nginx의 `WEB-04`에서 백엔드 디렉터리 목록을 확인하려면 `bash WEB04_check.sh marker.txt response.http`에 시험 파일 이름과 저장한 HTTP 응답을 전달합니다. 응답에 목록과 정확한 시험 파일 링크가 있으면 취약으로 기록합니다.

Nginx의 `WEB-18`에서 프록시·게이트웨이가 있으면 백엔드까지 확인합니다. 점검할 로컬 가상 호스트와 경로를 `CIIP_NGINX_DAV_HOST` 및 `CIIP_NGINX_DAV_PATH`에 지정합니다. 포트가 80이 아니면 `CIIP_NGINX_DAV_PORT`도 지정합니다. 점검은 루프백에 연결해 읽기 전용 HTTP OPTIONS를 보냅니다.

#### WEB-16 응답 헤더 증적

점검 대상의 리스너와 가상 호스트마다 정상 응답과 오류 응답의 헤더를 수집합니다. 두 응답은 같은 증적 파일에 담고 헤더 블록 사이의 빈 줄을 유지합니다. 증적 파일 하나가 가상 호스트·리스너 하나에 해당합니다. 정상 응답과 오류 응답을 서로 다른 파일로 전달하면, 정보 노출이 확인되지 않더라도 응답 쌍이 누락된 것으로 보고 수동진단합니다. 여러 호스트를 점검할 때는 호스트마다 수집한 파일을 인수로 각각 전달합니다. 다음 예시의 URL을 점검 대상에서 정상 및 오류 응답이 확인된 주소로 바꿉니다.

프록시를 경유해 curl로 수집할 때는 `--suppress-connect-headers`로 CONNECT 응답을 제외할 수 있습니다. 응답이 누락되거나 잘린 증적은 다시 수집합니다. 완전한 응답에서 노출이 확인된 경우에는 `취약`을 보고하고, 보고서의 확인 필요 건수에도 불완전한 증적을 기록합니다.

```bash
umask 077
curl -sS -D site.headers -o /dev/null https://site.example/
curl -sS -D - -o /dev/null https://site.example/known-missing >> site.headers
bash WEB16_check.sh site.headers
```

로컬 Docker에서 HTTP 200과 404 응답을 직접 수집해 다음 판정을 확인했습니다.

| 제품 | 양호 | 취약 |
| --- | --- | --- |
| Apache 2.4.71 | `ServerTokens Prod`로 제품명만 표시 | `ServerTokens Full`로 버전과 운영체제 노출 |
| Nginx 1.30.8 | `server_tokens off`로 제품명만 표시 | `server_tokens on`으로 버전 노출 |
| Tomcat 10.1.62 | 기본 커넥터에서 `Server` 헤더 생략 | 커넥터의 `server` 값에 제품명과 버전 표시 |

### IIS 진단 (PowerShell)

```powershell
cd 03.웹서버/IIS
# WEB-16은 점검 범위의 모든 바인딩에 대한 응답 헤더 증적을 사용합니다.
$env:CIIP_IIS_RESPONSE_HEADERS = ConvertTo-Json -InputObject @('C:\evidence\site-a.headers', 'C:\evidence\site-b.headers') -Compress
.\03.웹서버_IIS_run_all.ps1
# 여러 바인딩의 증적을 대조하려면 항목 스크립트에 파일 배열을 전달합니다.
.\WEB16_check.ps1 -HeaderPath @('C:\evidence\site-a.headers', 'C:\evidence\site-b.headers')
# WEB-26은 기본적으로 서버 전체의 로그 경로와 파일 권한을 검사합니다.
# 특정 사이트를 재점검할 때는 사이트 이름을 지정합니다.
.\WEB26_check.ps1 -SiteName 'Default Web Site'

# WEB-12는 IIS 사이트와 가상 디렉터리 경로를 자동 조회합니다.
# 자동 조회가 불가능하면 IIS 관리자에서 확인한 실제 경로를 직접 전달합니다.
# 직접 전달한 경로에서 링크가 나오면 취약, 나오지 않으면 전체 경로인지 확인하도록 수동진단합니다.
.\WEB12_check.ps1 -PhysicalRoot @('C:\inetpub\wwwroot', 'D:\sites\assets')
```

IIS `WEB-07`은 사이트·애플리케이션·가상 디렉터리에 매핑된 로컬 고정 드라이브를 점검합니다. 서비스 경로의 `iisstart.htm`이 Windows 구성요소 저장소의 IIS 기본 페이지와 SHA-256 해시가 일치하면 해당 경로를 취약으로 기록합니다. 수동진단이면 보고서의 백업·샘플 후보를 업무 배포 목록과 대조하고, 링크·네트워크 경로·접근 거부 경로는 운영 권한으로 확인하세요. 사이트에 매핑되지 않은 `iissamples`, `iishelp`, MSADC의 Sample, `IISADMPWD` 폴더도 있으면 후보로 표시합니다. `robots.txt`처럼 서비스에 필요한 파일은 유지하세요.

IIS `WEB-13`은 사이트와 로컬 하위 디렉터리의 유효 요청 필터에서 `.asa`·`.asax` 허용 여부와, 이 확장자를 실행하는 처리기 매핑을 확인합니다. 둘 중 하나라도 있으면 취약입니다. 로컬 디렉터리는 끝까지 탐색하므로 파일과 폴더가 많으면 점검이 오래 걸릴 수 있습니다. 네트워크 경로와 재분석 지점의 정책, DB 연결 파일의 실제 접근권한은 별도로 확인하세요.
