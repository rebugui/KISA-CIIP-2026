# KISA CIIP 2026 - 진단 스크립트 공개 저장소

**버전**: 1.0.1
**최종 수정**: 2026-04-20
**Repository**: https://github.com/rebugui/KISA-CIIP-2026

---

## 📋 개요

이 저장소는 **KISA(한국인터넷진흥원) 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드(2026)** 에 따른 기술적 취약점 진단 스크립트의 공개 버전입니다.


### 지원 플랫폼

| 카테고리 | 플랫폼 | 진단 항목 수 |
|----------|--------|-------------|
| Unix 서버 | Debian, RedHat, AIX, HP-UX, Solaris | U-01 ~ U-67 (67개 × 5 = 335) |
| Windows 서버 | Windows Server 2019+ | W-01 ~ W-64 (64개) |
| 웹서버 | Apache, Nginx, Tomcat (.sh) | WEB-01 ~ WEB-26 (26개 × 3 = 78) |
| 웹서버 | IIS (.ps1) | WEB-01 ~ WEB-26 (26개) |
| 웹서버 | JEUS, WebtoB (.sh) | 가이드 명시 항목 (각 18개, 20개) |
| DBMS | MySQL, PostgreSQL, Oracle (.sh) | D-01 ~ D-26 (26개 × 3 = 78) |
| DBMS | MSSQL (.sh, .ps1) | D-01 ~ D-26 (실행 환경별 26개, 총 52개) |
| DBMS | Altibase, Tibero, CUBRID (.sh) | 가이드 명시 항목 (각 16개, 16개, 7개) |
| PC | Windows PC | P-01 ~ P-18 (18개) |

**개별 점검 스크립트** 728개. 동일 항목의 Bash와 PowerShell 구현은 각각 집계합니다.

### 주요 기능

- **단일 항목 진단**: 개별 취약점 항목 진단
- **일괄 진단**: 전체 항목 자동 진단 및 통합 결과 생성
- **플랫폼 자동 감지**: OS 및 미들웨어 자동 식별
- **멀티 포맷 결과**: JSON + 텍스트 이중 결과 저장
- **보안**: 화이트리스트 기반 명령어 검증, 30초 타임아웃
- **KISA 가이드라인 내장**: 각 스크립트에 목적, 위협, 판단기준, 조치방법 포함

---

## 🚀 빠른 시작

### 1. 다운로드

```bash
git clone https://github.com/rebugui/KISA-CIIP-2026.git
cd KISA-CIIP-2026
```

### 2. 실행 권한 부여 (Unix/Linux)

```bash
chmod +x lib/*.sh
chmod +x 01.Unix서버/*/*_check.sh
chmod +x 03.웹서버/*/*_check.sh
chmod +x 08.DBMS/*/*_check.sh
```

### 3. 진단 실행

#### Unix 서버 (RedHat 예시)

```bash
cd 01.Unix서버/RedHat

# 단일 항목 진단
./U01_check.sh

# 전체 항목 일괄 진단
./01.Unix서버_RedHat_run_all.sh
```

#### Windows 서버

```powershell
cd 02.Windows서버

# 단일 항목 진단
powershell -ExecutionPolicy Bypass -File .\W01_check.ps1

# 전체 항목 일괄 진단
.\02.Windows서버_run_all.ps1
```

#### 웹서버 (Apache 예시)

```bash
cd 03.웹서버/Apache
./03.웹서버_Apache_run_all.sh
# WEB-16은 가상 호스트별 정상·오류 응답 헤더를 Python 3으로 확인합니다.
# bash WEB16_check.sh site.headers
# WEB-22는 승인 HTML과 필수 상태 코드의 HTTP 응답 원문을 Python 3으로 대조합니다.
# UTF-8 본문을 압축과 청크 전송 없이 수집합니다. Content-Length가 있으면 저장한 본문의 바이트 수와 일치해야 합니다.
# bash WEB22_check.sh --case 404 approved-404.html response-404.http --case 500 approved-500.html response-500.http
```

JEUS, WebtoB, Altibase, Tibero, CUBRID의 각 제품 폴더에서 `*_run_all.sh`를 실행하면 해당 제품이 가이드에 명시된 항목의 JSON·텍스트 보고서가 생성됩니다. Python 3이 필요합니다. 개별 스크립트의 위치 인수가 필요한 경우 `CIIP_RUN_ALL_ARGUMENTS`에 항목 ID와 문자열 배열을 담은 JSON 파일을 지정합니다. 예를 들어 JEUS에서 `{"WEB-04":["/srv/app/WEB-INF/jeus-web-dd.xml"]}`을 사용합니다. 항목별 환경 변수는 각 스크립트에 전달됩니다.

JEUS의 `WEB-25`는 `JEUS_HOME`에서 설치 버전을 조회합니다. WebtoB는 `WEBTOB_HOME`(6.1), `WEBTOB6_HOME_PATH`(6.0), `WEBTOBDIR`(5)에 지정된 설치 경로를 사용합니다. `WEB-07`과 `WEB-25`에서 여러 경로가 서로 다르면, 점검 대상에 해당하는 환경변수만 지정해 실행합니다. 결과에 기록된 버전을 실제 실행 버전, 벤더 보안 권고, 정기 패치 이력과 대조합니다.

`WEB-07`은 같은 설치 경로에 관리 명령과 제품 파일이 있는 경우 기본 콘텐츠 경로를 검사합니다. JEUS는 `lib/system/bootstrap.jar`, WebtoB는 `bin/wsboot`를 확인합니다. 관리 명령만 복사한 디렉터리는 수동진단으로 기록합니다.

Nginx `WEB-25`는 `nginx -v`의 버전 번호와, 패키지 관리자가 해당 실행 파일의 소유 패키지를 확인할 수 있을 때 배포판 리비전을 수집합니다. Linux에서 `CIIP_NGINX_SERVICE_PID`에 대상 Nginx의 PID를 지정하면 조회한 실행 파일과 실행 중 프로세스가 동일한 파일인지 확인합니다. 벤더 권고 적용 및 정기 패치 이력은 수동진단합니다.

Apache `WEB-25`도 Linux에서 `CIIP_APACHE_SERVICE_PID`에 대상 서버의 PID를 지정하면 조회한 실행 파일과 실행 중 프로세스의 파일을 비교합니다. 파일이 일치해도 패키지 릴리스와 배포판 보안 권고, 패치 적용 이력은 수동으로 대조합니다.

JEUS의 `WEB-04`는 실행 중인 애플리케이션의 `jeus-web-dd.xml` 사본 경로를 인수로 받습니다. 여러 애플리케이션을 점검할 때는 각 경로를 별도 인수로 전달합니다. Python 3이 필요하며 결과는 제공한 배포 서술자 범위에 한합니다.

JEUS의 `WEB-15`에는 적용 중인 서블릿 서술자와 `CIIP_JEUS_APPROVED_SERVLET_MAPPINGS`에 서블릿명과 URL 패턴을 탭으로 구분한 승인 목록을 전달합니다. 공통 서술자, 프래그먼트, 코드 및 애노테이션을 포함한 전체 앱의 유효 매핑과 앱별 승인을 확인한 경우에만 `CIIP_JEUS_MAPPING_SCOPE=complete`를 지정합니다.

JEUS의 `WEB-11`에는 적용 중인 내장 웹 서버의 `ws_engine.m`과 `--approved-root`를 지정합니다. 상대 문서 경로는 `--install-root`, `JEUS_WSDIR`, `JEUS_HOME/webserver` 순으로 확인한 내장 웹 서버 설치 경로에서 해석합니다.

WebtoB의 `WEB-04`는 실행 인스턴스의 WebtoB 5 `http.m` 또는 WebtoB 6 JSON·YAML 설정 사본을 인수로 받습니다. Python 3이 필요합니다. 확장자가 `.yaml` 또는 `.yml`인 사본에는 PyYAML이 필요합니다. 앵커, 별칭, 명시 태그, 중복 키가 있거나 분석할 수 없는 설정은 수동진단으로 보고합니다.

WebtoB의 `WEB-08`과 `WEB-11`은 WebtoB 6 JSON·YAML 설정 사본을 받습니다. YAML에는 PyYAML이 필요합니다. `WEB-08`은 업로드 한도와 별도로 검토한 다운로드 통제 상태를 `CIIP_WEBTOB_DOWNLOAD_LIMIT`으로 받습니다.

WebtoB의 `WEB-10`도 JSON·YAML 설정 사본을 받습니다. YAML에는 PyYAML이 필요합니다. `CIIP_WEBTOB_APPROVED_PROXY_ROUTES`에 `규칙명|경로|백엔드주소` 형식으로 승인 경로를 한 줄에 하나씩 지정합니다.

WebtoB의 `WEB-11`은 적용 중인 설정과 함께 `--install-root`로 대상 설치 경로를 받습니다. 인수를 생략하면 `WEBTOBDIR`(5), `WEBTOB6_HOME_PATH`(6.0), `WEBTOB_HOME`(6.1) 중 지정된 경로를 사용합니다. 서로 다른 경로가 설정되어 있다면 `--install-root`로 대상을 지정합니다.

WebtoB의 `WEB-12`와 `WEB-17`도 JSON·YAML 설정 사본을 받습니다. YAML에는 PyYAML이 필요합니다. `WEB-17`의 `CIIP_WEBTOB_APPROVED_ALIASES`에는 별칭 이름, URL 경로, 실제 경로를 탭으로 구분해 한 줄에 하나씩 지정합니다.

WebtoB의 `WEB-20`은 TLS 리스너의 JSON·YAML 설정 사본도 받습니다. YAML에는 PyYAML이 필요합니다. TLS가 활성화된 구성의 양호 판정에는 설정 포트와 일치하는 루프백 핸드셰이크 증적을 제공해야 합니다. 설정에 가상 호스트 이름이나 별칭이 있으면 선언된 이름별로 해당 포트의 핸드셰이크를 확인합니다.

WebtoB의 `WEB-06`은 WebtoB 5 `http.m` 사본을 사용합니다. KISA의 WebtoB 예시에는 `N`이 적혀 있지만 TmaxSoft의 WebtoB 5 문서는 `UpperDirRestrict=Y`를 제한 활성화 값으로 정의합니다. `N`, 미설정, 기타 버전은 URL Rewrite 등 실제 적용 정책을 확인하도록 수동 보고합니다.

Tomcat의 `WEB-26`은 `CIIP_TOMCAT_LOG_DIR`에 지정한 실제 파일 로그 경로를 검사합니다. 허용 권한은 디렉터리 `750`, 파일 `640` 이내입니다. 표준 출력이나 외부 수집기를 쓰면 실제 저장소 권한을 확인합니다.

Apache와 Nginx의 `WEB-26`은 각각 `CIIP_APACHE_LOG_DIR`과 `CIIP_NGINX_LOG_DIR`에 지정한 활성 파일 로그 디렉터리를 검사합니다. 로그가 표준 출력이나 외부 수집기로 전송되면 실제 저장소의 접근 권한을 수동으로 확인합니다.

Apache·Nginx·Tomcat·JEUS·WebtoB의 활성 파일 로그가 여러 디렉터리에 분산되어 있으면 `WEB26_check.sh`에 모든 절대 경로를 개별 인수로 지정합니다. 일괄 실행에서는 `CIIP_RUN_ALL_ARGUMENTS`가 가리키는 JSON에 `{"WEB-26":["/var/log/nginx","/srv/audit/nginx"]}`처럼 경로를 넣습니다. 명시한 경로가 단일 경로 환경 변수보다 우선합니다. 누락되거나 파일 로그가 없는 경로는 수동 확인이 필요하며, 다른 경로에서 확인된 권한 초과는 취약으로 보고합니다.

Apache·Nginx·Tomcat·JEUS·WebtoB의 `WEB-26`은 로그와 상위 경로의 소유자도 확인합니다. root와 점검 실행 계정 외에 승인된 로그 소유자가 있으면 해당 제품의 `CIIP_*_LOG_UID`에 숫자 UID를 지정합니다. 예를 들어 Tomcat에는 `CIIP_TOMCAT_LOG_UID`를 사용합니다.

Tomcat의 `WEB-09`는 실행 중인 Tomcat Java 프로세스의 유효 UID를 확인합니다. `CIIP_TOMCAT_SERVICE_UID`에 승인된 숫자 UID를 지정합니다. 유효 UID 0은 취약, 승인 UID가 없거나 실제 UID와 다르면 수동진단입니다.

JEUS의 `WEB-09`는 관리 대상 서버와 WebAdmin을 제공하는 마스터 서버의 유효 UID를 함께 확인합니다. 승인된 서비스 계정의 숫자 UID를 `CIIP_JEUS_SERVICE_UID`에 지정합니다.

Apache와 Nginx의 `WEB-09`는 각각 `CIIP_APACHE_WORKER_UID`와 `CIIP_NGINX_WORKER_UID`로 승인된 전용 worker 계정의 숫자 UID를 받습니다. 유효 UID 0인 worker는 취약, 승인 UID가 지정되지 않았거나 일치하지 않으면 수동진단으로 보고합니다.

Nginx `WEB-14`에는 실제 보호 대상인 주요 설정 파일과 디렉터리의 절대 경로를 각각 전달합니다. `CIIP_NGINX_SERVICE_UID`와 `CIIP_NGINX_SERVICE_GID`에 승인된 소유자와 그룹의 숫자 ID를 지정합니다. 운영 설정의 include 파일을 포함해 점검 범위를 구성합니다.

Apache `WEB-14`도 보호 대상 경로를 인수로 받고 `CIIP_APACHE_SERVICE_UID`·`CIIP_APACHE_SERVICE_GID`를 사용합니다. Apache `WEB-08`은 검토한 업로드 경로별 유효 `LimitRequestBody` 값을 바이트 단위로 받고, 확인한 다운로드 정책을 `CIIP_APACHE_DOWNLOAD_LIMIT`에 지정합니다. 사용할 수 있는 값은 `LIMITED`, `DISABLED`, `UNLIMITED`입니다. 리버스 프록시 경로는 실제 요청 결과와 백엔드 정책에서 유효한 업로드 한도를 확인합니다. 시험 환경에서 각 경로에 한도와 같은 크기 및 한도를 1바이트 넘는 요청을 보내 응답을 확인합니다. 다운로드도 한도 이하와 초과 요청의 결과를 각각 기록합니다. 예를 들어 1,024바이트 제한이 확인된 경로 하나와 한도를 확인할 수 없는 경로 하나는 `CIIP_RUN_ALL_ARGUMENTS`의 JSON에 `"WEB-08": ["1024", "UNKNOWN"]`으로 지정합니다.

Tomcat `WEB-10`에는 실제 `server.xml`을 전달합니다. 커넥터와 실제 프록시 경로의 승인 여부를 검토한 후 `CIIP_TOMCAT_PROXY_REVIEW`에 `APPROVED` 또는 `UNAPPROVED`를 설정합니다. `WEB-11`에는 운영에서 확인한 문서 루트들의 절대 경로를 전달하고, `CIIP_TOMCAT_APPROVED_ROOTS`에는 한 줄당 하나의 승인 루트가 적힌 파일을 지정합니다.

Tomcat `WEB-12`에는 실제 `server.xml`과 적용 대상 Context 서술자를 전달합니다. 전역·호스트·앱 범위와 링크 설정을 모두 확인했다면 `CIIP_TOMCAT_LINK_SCOPE=complete`를 설정합니다. `WEB-13`에는 DB 연결을 정의하는 운영 서술자를 전달하고, 소유권과 웹 접근 제한 및 불필요한 스크립트 매핑을 검토한 경우 `CIIP_TOMCAT_DATA_SOURCE_ACCESS_REVIEW=RESTRICTED`를 지정합니다.

Tomcat `WEB-06`에는 상위 경로 접근 정책에 적용되는 Context 서술자를 전달하고 전체 범위를 확인한 경우 `CIIP_TOMCAT_PARENT_SCOPE=complete`를 지정합니다. `WEB-15`에는 적용 중인 `web.xml`과 앱 서술자를 전달합니다. 전체 매핑을 확인하면 `CIIP_TOMCAT_MAPPING_SCOPE=complete`를, 업무 승인 검토 결과는 `CIIP_TOMCAT_MAPPING_REVIEW`에 `APPROVED` 또는 `UNAPPROVED`로 지정합니다.

Nginx와 Tomcat의 `WEB-24`에는 실제 문서 루트와 업로드 디렉터리를 각각 `CIIP_NGINX_DOCUMENT_ROOT`·`CIIP_NGINX_UPLOAD_DIR` 또는 `CIIP_TOMCAT_DOCUMENT_ROOT`·`CIIP_TOMCAT_UPLOAD_DIR`에 절대 경로로 지정합니다. 분리된 경로에 기타 사용자 권한이 없으면 웹 경로 매핑과 ACL·그룹 권한을 수동으로 확인합니다.

Nginx `WEB-04/05/06/07/08/10/11/12/17/18/19/20`는 Python 3과 `nginx -T`로 기본 설정과 include 파일을 검사합니다. `WEB-10/17`에서 프록시 또는 별칭이 발견되면 업무 필요성을 확인하도록 수동진단으로 보고합니다. 서비스가 별도의 설정 파일을 사용하면 `CIIP_NGINX_CONFIG`에 해당 파일의 절대 경로를 지정합니다. 디스크의 설정이 실제 서비스에 적용되었는지는 운영 환경에서 확인합니다.

Tomcat의 `WEB-01`은 `CATALINA_BASE/conf/tomcat-users.xml` 또는 인수로 지정한 실제 XML 사용자 DB에서 관리 역할과 그룹을 확인합니다. 이 XML이 관리 계정 전체를 포함한다고 확인한 경우에만 `CIIP_TOMCAT_MANAGER_SCOPE=complete`를 지정합니다. 다른 Realm으로 관리 계정을 공급하면 해당 계정 출처를 수동으로 확인합니다.

Tomcat의 `WEB-02`는 선택한 XML 사용자 DB에서 관리 계정과 비밀번호 속성 누락을 집계합니다. `bash WEB02_check.sh tomcat-users.xml server.xml context.xml`처럼 사용자 DB 다음에 Realm 서술자를 전달하면 CredentialHandler 알고리즘 선언도 집계합니다. 실제 관리 애플리케이션에 적용되는 Realm과 비밀번호 정책은 수동으로 확인합니다.

Tomcat의 `WEB-23`에는 실제 서버 및 배포 Context 서술자 경로를 전달할 수 있습니다. 전체 범위를 확인했다면 `CIIP_TOMCAT_LDAP_SCOPE=complete`를 지정합니다. JNDIRealm을 찾으면 인증 방식과 LDAP 비밀번호 정책을 수동으로 확인합니다. LDAP 서버의 현재 기본 정책과 기존 계정에 적용된 저장 알고리즘을 함께 확인하고, 증적에는 알고리즘별 집계만 남깁니다. Tomcat 10.1.62에서 JNDIRealm의 `digest` 속성은 적용되지 않았습니다.

Tomcat의 `WEB-04`에서 배포 서술자 간 목록 설정이 다르면 적용 범위를 확인합니다. 실제 디렉터리 목록 응답을 수집한 경우 `bash WEB04_check.sh --listing-response marker.txt response.http`로 승인된 테스트 파일의 목록 노출을 확인할 수 있습니다.

Apache의 `WEB-04`는 모듈을 조회하고, 목록 노출을 확인할 때는 `bash WEB04_check.sh ciip-marker.txt response.http`처럼 승인된 테스트 파일 이름과 저장한 HTTP 헤더·본문을 받습니다. 테스트 파일은 운영 데이터가 없는 점검용 디렉터리에 둡니다. 모듈이 로드된 상태에서 목록 노출 증적이 없으면 포함 설정과 디렉터리별 유효 옵션을 수동으로 확인합니다.

Apache의 `WEB-18`은 조회한 설정에서 WebDAV 모듈이 로드되었는지 확인합니다. 실제 포함 설정이 적용된 HTTP 경로는 `CIIP_APACHE_DAV_HOST`, `CIIP_APACHE_DAV_PATH`, 필요하면 `CIIP_APACHE_DAV_PORT`를 지정해 루프백 OPTIONS 응답으로 확인합니다. 모듈이 로드됐고 활성 증적을 얻지 못하면 수동진단으로 보고합니다. 비표준 주 설정은 `CIIP_APACHE_CONFIG`로 지정합니다.

Tomcat의 `WEB-17`은 서버·호스트·애플리케이션의 Context 서술자에서 별도 `docBase`와 Context 경로를 집계합니다. 전체 배포 범위를 확인했다면 실제 서술자를 인수로 전달하고 `CIIP_TOMCAT_CONTEXT_SCOPE=complete`를 지정합니다. 명시된 경로의 업무 필요성은 수동으로 확인합니다.

Tomcat의 `WEB-19`는 배포 XML의 SSI 서블릿과 필터 매핑을 확인합니다. 전체 배포 서술자를 인수로 전달하고 범위를 확인한 경우 `CIIP_TOMCAT_SSI_SCOPE=complete`를 지정합니다. 별도 appBase와 WAR의 서술자도 검토 범위에 포함합니다.

Apache의 `WEB-19`는 `-M`으로 SSI 모듈을 확인합니다. 서비스가 기본값과 다른 설정 파일을 사용하면 `CIIP_APACHE_CONFIG`에 실제 기본 설정 파일을 지정합니다. 모듈이 로드되면 적용된 디렉터리 옵션과 필터를 수동으로 확인합니다.

Apache, JEUS, WebtoB의 `WEB-24`에는 각각 `CIIP_APACHE_*`, `CIIP_JEUS_*`, `CIIP_WEBTOB_*` 접두어와 `UPLOAD_DIR`, `DOCUMENT_ROOT`를 조합해 적용 중인 두 경로를 지정합니다. 경로가 분리되어 있어도 웹 매핑과 ACL 및 그룹 접근 권한은 수동으로 확인합니다.

Apache의 `WEB-20`은 Python 3으로 지정한 로컬 HTTPS 가상 호스트의 TLS 핸드셰이크를 확인합니다. `CIIP_HTTPS_HOST`, `CIIP_HTTPS_PORT`(기본 443), `CIIP_HTTP_LOOPBACK`(기본 127.0.0.1)을 지정합니다. 호스트를 생략하면 `CIIP_HTTP_HOST`를 사용합니다. 리스너와 가상 호스트마다 반복 실행합니다. 인증서 신뢰와 이름 일치는 별도 확인 항목입니다.

Apache, Nginx, WebtoB의 `WEB-21`은 Python 3으로 루프백에서 지정한 가상 호스트의 HTTP 응답을 확인합니다. `CIIP_HTTP_HOST`, `CIIP_HTTP_PORT`와 상태를 변경하지 않는 `CIIP_HTTP_PATH`를 지정합니다. HTTPS 목적지가 다르면 `CIIP_HTTPS_HOST` 및 `CIIP_HTTPS_PORT`를 지정합니다. 결과는 선택한 경로에 한하며 HTTPS 목적지까지 연결하지 않습니다.

Tomcat의 `WEB-03`은 `CATALINA_BASE` 아래의 `conf/tomcat-users.xml` 권한을 확인합니다. `WEB-07`은 `CATALINA_BASE/webapps`의 기본 매뉴얼과 예제를 점검합니다. 활성 Host가 다른 `appBase`를 사용하면 `CIIP_TOMCAT_WEBAPPS_DIR`로 그 경로를 지정합니다.

#### DBMS (MySQL 예시)

```bash
cd 08.DBMS/mysql

export DB_HOST=localhost DB_PORT=3306 DB_USER=audit_user
read -r -s -p 'MySQL 비밀번호: ' DB_PASSWORD
export DB_PASSWORD
export CIIP_MYSQL_CONFIG=/etc/my.cnf
bash ./08.DBMS_MySQL_run_all.sh
unset DB_PASSWORD
```

`DB_PORT`를 지정하면 `DB_HOST=localhost`에서도 해당 포트에 TCP로 연결합니다. Unix 기본 소켓으로 진단하려면 `DB_HOST=localhost`로 설정하고 `DB_PORT`를 지정하지 않습니다.

MySQL 계정 및 권한 점검에는 대상 인스턴스의 전체 카탈로그를 조회할 수 있는 승인된 계정을 사용합니다. 승인 목록은 `D-02`의 `CIIP_MYSQL_APPROVED_ACCOUNTS`, `D-11`의 `CIIP_MYSQL_SYSTEM_TABLE_APPROVED_ADMINS`, `D-21`의 `CIIP_MYSQL_GRANT_OPTION_APPROVED_ADMINS`에 지정합니다. 각 파일에는 `사용자@호스트`를 한 줄에 하나씩 기록합니다. `D-04`의 `CIIP_MYSQL_APPROVED_ADMIN_GRANTS`에는 `사용자@호스트|SYSTEM:ADMIN`을 사용합니다.

`D-03`의 기관 정책 기준은 `CIIP_MYSQL_PASSWORD_MAX_DAYS`와 `CIIP_MYSQL_PASSWORD_MIN_LENGTH`로 지정합니다. `D-06`의 `CIIP_MYSQL_ACCOUNT_USAGE_EVIDENCE`에는 실제 로그인 증적에서 확인한 `사용자@호스트<TAB>사용유형`을 기록합니다. 사용 유형은 `INDIVIDUAL`, `SHARED`, `NON_INTERACTIVE`, `UNKNOWN`입니다. 증적이 필요한 항목은 해당 자료를 제공해야 양호 또는 취약을 확정할 수 있습니다.

MySQL 8.0.46·8.4.13에서 `D-08`은 `mysql.user`의 `User`, `plugin`, `account_locked` 열 조회로 검증했습니다. `D-05`와 `D-09`를 함께 점검할 때는 `Password_reuse_history`, `Password_reuse_time`, `User_attributes`도 사용합니다. 이 세 점검은 인증 문자열 열을 읽지 않고 판정합니다. 전체 일괄 진단에서 다른 항목은 추가 조회 권한이나 별도 증적이 필요할 수 있습니다.

PostgreSQL Bash 스크립트의 SQL 연결에는 `DB_ADMIN_USER`, `DB_ADMIN_PASS`, `DB_HOST`, `DB_PORT`를 사용합니다. 일괄 실행 전에 같은 연결 설정으로 `psql`에서 `SELECT current_user;`를 실행해 대상 계정을 확인합니다. 계정에 `pg_authid` 조회 권한이 없으면 `D-08`은 수동진단으로 보고됩니다.

PostgreSQL의 `D-02`에는 `CIIP_POSTGRES_APPROVED_ROLES`, `D-04`에는 `CIIP_POSTGRES_APPROVED_SUPERUSERS`로 대상 서버의 승인 역할 목록 파일을 지정합니다. 역할 이름은 카탈로그 표기와 동일하게 한 줄에 하나씩 기록합니다. 목록을 제공하지 않으면 해당 항목은 수동 확인으로 보고됩니다.

`D-20`은 `CIIP_POSTGRES_DATABASE`에 지정한 데이터베이스의 사용자 관계 객체 및 루틴 소유자를 확인합니다. 기본값은 `postgres`입니다. 데이터베이스마다 실행하고 해당 데이터베이스에 적용되는 승인 소유자 목록을 `CIIP_POSTGRES_APPROVED_OBJECT_OWNERS`로 지정합니다.

SQL Server Linux의 Bash `D-14`는 단독 실행에서 주요 파일 또는 디렉터리의 절대 경로를 인수로 받습니다. 일괄 실행에서는 `CIIP_MSSQL_CONFIG`에 확인할 절대 경로 하나를 지정합니다. 지정한 경로와 상위 디렉터리의 권한을 확인하고, 심볼릭 링크를 거치면 실제 대상의 상위 경로도 확인합니다. 전체 주요 파일 목록, 소유권 또는 ACL 검토가 필요하면 수동진단으로 남습니다.

SQL Server Bash·PowerShell의 `D-20`과 `D-21`은 일괄 실행 전에 `CIIP_MSSQL_DATABASE`로 대상 데이터베이스를 지정합니다. 개별 실행에서는 첫 번째 인수가 우선하며, 둘 다 생략하면 `master`를 확인합니다. 승인 정책이 다른 데이터베이스는 각각 실행합니다.

Altibase와 Tibero의 `D-25`는 각각 `ALTIBASE_HOME`과 `TB_HOME` 아래의 설치 빌드를 조회합니다. Tibero는 대상 인스턴스의 `TB_SID`도 지정합니다. 실행 중인 DB의 빌드와 일치하는지 확인하고 벤더 보안 권고와 대조합니다.

Altibase에서는 대상 인스턴스의 승인된 읽기 전용 세션에서 `running_build_inventory.sql`을 실행하고, 완전한 출력 파일을 `CIIP_ALTIBASE_RUNNING_BUILD_EVIDENCE`로 지정할 수 있습니다. D-25가 설치 빌드와 실행 빌드를 각각 기록하고 일치 여부를 표시합니다. 증적을 수집한 세션과 설치 경로가 같은 인스턴스를 가리키는지 확인한 뒤, 공급사 보안 권고와 패치 이력을 대조합니다.

Tibero에서는 제품 디렉터리의 `running_build_inventory.sql`이 `V$VERSION`에서 실행 빌드 번호를 조회합니다. 같은 대상의 조회 출력 파일을 `CIIP_TIBERO_RUNNING_BUILD_EVIDENCE`로 지정하면 `tbboot -v`의 설치 빌드 번호와 대조합니다. 설치 버전 출력에 빌드 번호가 없으면 실행 번호만 기록하고 설치 측 번호를 추가로 확인하도록 안내합니다.

공개 Docker 이미지에서 SQL 점검을 검증하려면 벤더가 발급한 유효 라이선스가 필요합니다. 설치 빌드 조회는 엔진 기동 없이 수행할 수 있습니다. Altibase 7.3.0.2.0과 8.1.0.0.1, Tibero 7.2.6 Build 322442에서 설치 빌드와 증적 없는 통합 실행을 확인했습니다. [Altibase 이미지 안내](https://hub.docker.com/r/altibase/altibase) [Altibase 지원 포털](https://support.altibase.com/en/) [Tibero 이미지 안내](https://hub.docker.com/r/tiberoofficial/tibero) [Tibero 체험 라이선스 안내](https://www.tibero.com/en/downloads/Tibero)

Altibase 8.1 이미지의 시작 모드는 `MODE=foreground`입니다. 라이선스 검사에는 MAC 주소가 있는 인터페이스가 필요하므로, 외부 접속을 차단한 Docker 내부 네트워크에서 기동합니다.

JEUS와 WebtoB의 실환경 검증에는 대상 버전의 설치본과 유효한 라이선스가 필요합니다. JEUS 9.1 설치본에는 체험 라이선스가 포함되며, WebtoB 5.4 체험판과 데모 라이선스는 공급사 TechNet에서 제공합니다. 설정이나 응답 증적 없이 실행하면 수동진단 결과가 생성됩니다. [JEUS 설치 안내](https://docs.tmaxsoft.com/en/jeus/9.1/getting-started-guide/chapter-installation-outline.html) [WebtoB 설치 안내](https://docs.tmaxsoft.com/en/webtob/5.4/installation-guide/chapter-installation-overview.html)

WebtoB 설정 파일을 전달하기 전에 설치 버전과 파일 형식을 확인합니다. 5.x의 `http.m` 예시는 6.1의 `webtob-config.yaml`에 그대로 적용할 수 없습니다. 제품별 실제 기동을 검증하려면 해당 버전의 공식 설치본을 사용합니다. [WebtoB 6.1 설치 준비](https://docs.tmaxsoft.com/en/webtob/6.1/installation-guide/preparing-installation.html)

Altibase와 Tibero의 `D-02`는 승인된 읽기 전용 세션에서 각 제품 디렉터리의 `account_inventory.sql`을 실행해 전체 카탈로그 결과를 수집합니다. 행이 잘리거나 줄바꿈되지 않도록 클라이언트 출력 폭을 설정합니다. 결과 파일은 `CIIP_ALTIBASE_ACCOUNT_EVIDENCE` 또는 `CIIP_TIBERO_ACCOUNT_EVIDENCE`로, 같은 DB의 승인 목록은 `CIIP_ALTIBASE_APPROVED_ACCOUNTS` 또는 `CIIP_TIBERO_APPROVED_ACCOUNTS`로 지정합니다. 승인 목록에는 카탈로그와 동일한 계정명을 한 줄에 하나씩 기록합니다.

Altibase의 현재 `account_inventory.sql`은 사용자 정의 역할을 D-02·D-06의 계정 검토에서 제외합니다. 기존 수집본에 역할이 섞여 있으면 현재 SQL로 다시 수집하고 승인 목록과 사용 구분 증적을 다시 대조하세요. 내장 `PUBLIC`은 수집 결과에 남으므로 사용 구분 증적에서는 `NON_INTERACTIVE`로 기록합니다. Altibase D-02·D-06 계정 증적에는 내장 계정 `SYS`와 `SYSTEM_`가 모두 있어야 합니다.

Altibase `D-01`은 `SYS`와 `SYSTEM_`의 상태와 초기 비밀번호 변경 이력을 확인해야 양호를 반환합니다. `default_account_status.sql`로 현재 상태를 조회한 뒤 검토한 증적을 `CIIP_ALTIBASE_DEFAULT_ACCOUNT_EVIDENCE`로 지정합니다. `SYS`만 기록한 기존 증적에서 초기 비밀번호 유지가 확인되면 취약, 그 외에는 수동진단입니다.

Altibase와 Tibero의 `D-04`는 각 제품 디렉터리의 `grant_inventory.sql`이 수집한 시스템 권한과 역할 부여를 승인 목록과 대조합니다. 제품별 `CIIP_ALTIBASE_GRANT_EVIDENCE` 또는 `CIIP_TIBERO_GRANT_EVIDENCE`와 대응하는 `*_APPROVED_GRANTS`를 지정합니다. 승인 목록에는 조회된 `계정|SYSTEM:권한`, `계정|ROLE:역할`, `SYS|BUILTIN`을 한 줄에 하나씩 기록합니다. Tibero는 관리 권한을 위임할 수 있는 기록의 `:ADMIN` 접미사도 비교합니다.

두 제품 모두 관리자 범위로 제한한 `CIIP:D04ADMIN:` 증적을 사용합니다. 기존 증적이 있으면 현재 `grant_inventory.sql`로 다시 수집하세요. 관리자 시스템 권한이 있는 역할은 역할 자체의 권한과 계정에 부여된 역할 기록을 각각 검토합니다. Altibase에서는 `SYSTEM_|BUILTIN`도 기관 승인 기준에 따라 목록에 기록합니다. Tibero에서는 다른 역할을 통해 상속된 관리자 권한에 이르는 각 역할 부여도 검토합니다.

Altibase `D-20`은 승인된 읽기 전용 세션에서 실행한 `object_owner_inventory.sql` 결과를 `CIIP_ALTIBASE_OBJECT_OWNER_EVIDENCE`로 받습니다. 같은 인스턴스의 승인된 객체 소유자 목록은 `CIIP_ALTIBASE_APPROVED_OBJECT_OWNERS`로 지정합니다. 별도 권한을 부여하지 않은 객체도 카탈로그의 실제 소유자를 검사합니다. [Altibase 객체 메타 테이블](https://manual.altibase.com/7.3/ref/general/3.-The-Data-Dictionary/Meta-Tables/)

Altibase `D-21`은 승인된 읽기 전용 세션에서 실행한 `grant_option_inventory.sql` 결과를 `CIIP_ALTIBASE_GRANT_OPTION_EVIDENCE`로 받습니다. 재부여 주체가 있으면 `CIIP_ALTIBASE_GRANT_OPTION_APPROVED_ADMINS`에 같은 인스턴스에서 실제 관리자 권한과 기관 승인을 확인한 계정만 한 줄에 하나씩 지정하세요. Altibase에서 역할에 객체 권한을 부여할 때는 `WITH GRANT OPTION`을 사용할 수 없습니다. 일반 사용자의 불필요한 재부여 권한은 회수하고 업무에 필요한 객체 권한만 역할에 부여하세요. [Altibase GRANT 문서](https://manual.altibase.com/7.3/ref/sql/3.-Data-Definition-Language/GRANT/)

Altibase와 Tibero의 `D-09`는 각 제품 디렉터리의 `login_limit_inventory.sql` 결과를 사용합니다. 결과 파일을 `CIIP_ALTIBASE_LOGIN_LIMIT_EVIDENCE` 또는 `CIIP_TIBERO_LOGIN_LIMIT_EVIDENCE`로 지정합니다. Tibero는 데이터베이스 비밀번호 계정의 프로파일 상속을 확인합니다. 외부 인증 계정의 제한은 해당 인증 시스템에서 확인합니다.

Altibase와 Tibero의 `D-05`는 각 제품 디렉터리의 `password_reuse_inventory.sql` 결과를 사용합니다. 결과 파일은 `CIIP_ALTIBASE_PASSWORD_REUSE_EVIDENCE` 또는 `CIIP_TIBERO_PASSWORD_REUSE_EVIDENCE`로 지정합니다. Altibase는 계정 카탈로그의 재사용 횟수와 `SYS_PASSWORD_LIMITS_`의 재사용 대기 기간을 확인합니다. 조회 결과로 제한을 확인할 수 없는 계정은 수동진단으로 보고합니다.

- Altibase `D-05`·`D-09`는 비밀번호 정책이 꺼진 로그인 가능 계정을 기준 미충족으로 집계합니다. 정책이 꺼진 잠긴 계정은 정책 적용 여부를 수동으로 확인합니다.
- Tibero `D-05`·`D-09`는 누락되거나 중복된 프로파일 값을 확인 필요로 집계합니다. `D-05`에서 재사용 기간과 횟수가 모두 `UNLIMITED`인 경우에는 대상 버전에서 실제 정책 동작을 확인합니다.
- 위 집계 조건은 합성 카탈로그로 회귀 검증했습니다. 제품의 SQL 클라이언트에서 조회를 성공적으로 마친 증적만 실제 진단에 사용합니다. 실행 중인 Altibase·Tibero에서의 SQL 검증에는 유효한 라이선스가 필요합니다.

Altibase와 Tibero의 `D-10`은 Python 3으로 실행 중인 리스너의 설정 사본을 검사합니다. Altibase는 `altibase.properties`, Tibero는 `$TB_SID.tip` 경로를 첫 번째 인수로 전달합니다. 외부 허용 목록이 적용 중이면 그 사본을 두 번째 인수로 전달합니다. 대상 인스턴스에 적용된 사본인지 확인한 뒤 `CIIP_D10_ACTIVE_CONFIG=1`과 `CIIP_D10_ADDRESS_FAMILY=ipv4|ipv6|both` 중 실제 주소 체계를 지정합니다. 리스너 밖의 방화벽 정책은 별도로 확인합니다. Altibase 설정에 `NET_CONN_IP_STACK`이 명시되어 있으면 입력한 주소 체계와 대조합니다. 값이 일치하지 않거나 설정이 중복되면 수동진단으로 기록합니다. Altibase는 규칙의 적용 순서에 따라 판정이 달라지면 수동진단으로 보고합니다. 적용 순서를 실제 연결이나 해당 버전의 공급사 안내에서 확인했으면 `CIIP_ALTIBASE_ACCESS_RULE_ORDER=first-match` 또는 `permit-priority`를 지정합니다. Tibero의 외부 허용 목록에는 세미콜론으로 구분한 주소도 사용할 수 있습니다. [Tibero 외부 허용 목록 안내](https://support.tibero.com/hc/ko/articles/13805819738639-LSNR-INVITED-IP-LSNR-INVITED-IP-FILE-%EC%84%A4%EC%A0%95-%EC%8B%9C-%EC%A3%BC%EC%9D%98-%EC%82%AC%ED%95%AD)

#### PC

```powershell
cd 07.PC

# 단일 항목 진단
powershell -ExecutionPolicy Bypass -File .\P01_check.ps1

# 전체 항목 일괄 진단
.\07.PC_run_all.ps1
```

---

## 📁 디렉토리 구조

```
KISA-CIIP-2026/
├── lib/                          # 공유 라이브러리
│   ├── common.sh                 # 공통 함수 (호스트네임, 경로 생성)
│   ├── result_manager.sh         # 결과 파일 생성, JSON/TXT 출력
│   ├── command_validator.sh      # 명령어 화이트리스트 검증
│   ├── timeout_handler.sh        # 타임아웃 처리, 재시도 로직
│   ├── platform_detector.sh      # 플랫폼 자동 감지
│   ├── dbms_connector.sh         # DBMS 연결, 3회 재시도
│   ├── json_formatter.sh         # JSON 포맷팅
│   ├── output_mode.sh            # dual/json/text 출력 모드
│   ├── result_manager.ps1        # PowerShell 결과 저장
│   ├── output_format.ps1         # PowerShell 출력 모드
│   └── ...
│
├── 01.Unix서버/
│   ├── RedHat/                   # U-01 ~ U-67 (67개)
│   │   ├── U01_check.sh ~ U67_check.sh
│   │   └── 01.Unix서버_RedHat_run_all.sh
│   ├── Debian/                   # U-01 ~ U-67 (67개)
│   ├── AIX/                      # U-01 ~ U-67 (67개)
│   ├── HP-UX/                    # U-01 ~ U-67 (67개)
│   └── Solaris/                  # U-01 ~ U-67 (67개)
│
├── 02.Windows서버/
│   ├── W01_check.ps1 ~ W64_check.ps1
│   └── 02.Windows서버_run_all.ps1
│
├── 03.웹서버/
│   ├── Apache/                   # WEB-01 ~ WEB-26 (.sh)
│   ├── Nginx/                    # WEB-01 ~ WEB-26 (.sh)
│   ├── Tomcat/                   # WEB-01 ~ WEB-26 (.sh)
│   ├── IIS/                      # WEB-01 ~ WEB-26 (.ps1)
│   ├── JEUS/                     # 가이드 명시 18개 (.sh)
│   └── WebtoB/                   # 가이드 명시 20개 (.sh)
│
├── 07.PC/
│   ├── P01_check.ps1 ~ P18_check.ps1
│   └── 07.PC_run_all.ps1
│
└── 08.DBMS/
    ├── mysql/                    # D-01 ~ D-26 (.sh)
    ├── postgresql/               # D-01 ~ D-26 (.sh)
    ├── Oracle/                   # D-01 ~ D-26 (.sh)
    ├── MSSQL/                    # D-01 ~ D-26 (.sh, .ps1)
    ├── Altibase/                 # 가이드 명시 16개 (.sh)
    ├── Tibero/                   # 가이드 명시 16개 (.sh)
    └── CUBRID/                   # 가이드 명시 7개 (.sh)
```

---

## 📊 결과 파일

### 저장 위치

```
results/YYYYMMDD/
├── hostname_U01_result_20260407_143020.json
├── hostname_U01_result_20260407_143020.txt
└── hostname_Unix_RedHat_all_results_20260407_150000.json
```

### JSON 결과 예시

```json
{
  "item_id": "U-01",
  "item_name": "root 계정 원격 접속 제한",
  "status": "양호",
  "diagnosis_result": "GOOD",
  "timestamp": "2026-04-07T14:30:20+09:00",
  "hostname": "server01",
  "inspection_summary": "SSH 설정 확인 완료",
  "command_result": "PermitRootLogin no",
  "guideline": {
    "purpose": "KISA 보안 권고사항 준수",
    "threat": "root 원격 접속 허용 시 시스템 탈취 가능성",
    "criteria_good": "PermitRootLogin no 설정",
    "criteria_bad": "PermitRootLogin yes 설정",
    "remediation": "SSH 설정 파일에서 PermitRootLogin no 설정"
  }
}
```

---

## 🔒 보안 기능

### 1. 명령어 화이트리스트

모든 명령어는 화이트리스트 검사를 거칩니다:

**허용 명령어** (40+개):
```bash
cat, ls, grep, awk, sed, head, tail, find, uname, hostname, df, ps, etc.
```

**금지 패턴** (30+개):
```bash
rm -rf, DROP TABLE, shutdown, kill -9, userdel, etc.
```

### 2. DBMS 연결 보안

- **3회 재시도**: 연결 실패 시 5초 간격으로 최대 3회 재시도
- **30초 타임아웃**: 응답 없는 연결 자동 종료
- **stdin 입력**: 비밀번호 안전 입력 (`read -s`)
- **SELECT 전용**: DBMS 쿼리는 SELECT만 허용

### 3. 타임아웃 처리

```bash
DEFAULT_TIMEOUT=30s       # 기본 명령어 타임아웃
PROMPT_TIMEOUT=60s        # 사용자 응답 타임아웃
```

---

## 🛠️ 아키텍처

### 핵심 라이브러리

| 라이브러리 | 기능 | 참조 수 |
|-----------|------|--------|
| common.sh | 기반 함수 (호스트네임, 경로 생성) | 전체 Unix 스크립트 |
| result_manager.sh | 결과 파일 생성, JSON/TXT 출력 | 전체 Unix 스크립트 |
| command_validator.sh | 명령어 화이트리스트 검증 | 전체 Unix 스크립트 |
| timeout_handler.sh | 타임아웃 처리, 재시도 로직 | 전체 Unix 스크립트 |
| output_mode.sh | dual/json/text 모드 | 전체 Unix 스크립트 |
| dbms_connector.sh | DBMS 연결, 3회 재시도 | DBMS 스크립트 |
| platform_detector.sh | 플랫폼 자동 감지 | 전체 Unix 스크립트 |
| result_manager.ps1 | PowerShell 결과 저장 | Windows/PC 스크립트 |

### 진단 스크립트 구조

모든 스크립트는 **Template Method 패턴**을 따릅니다:

```bash
#!/bin/bash
# 메타데이터
ITEM_ID="U-01"
ITEM_NAME="root 계정 원격 접속 제한"

# 라이브러리 로드
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/common.sh"
source "$(dirname "${BASH_SOURCE[0]}")/../../lib/result_manager.sh"

# KISA 가이드라인 정보
GUIDELINE_PURPOSE="..."
GUIDELINE_THREAT="..."
GUIDELINE_CRITERIA_GOOD="..."
GUIDELINE_CRITERIA_BAD="..."
GUIDELINE_REMEDIATION="..."

# 진단 함수 (Template Method)
diagnose() {
    # 1. 서비스/설정 감지
    # 2. 판정 (GOOD/VULNERABLE/MANUAL/N/A)
    # 3. 결과 저장
}

# 메인 함수
main() {
    show_diagnosis_start "$ITEM_ID" "$ITEM_NAME"
    diagnose
    show_diagnosis_complete "$ITEM_ID" "$ITEM_NAME"
}

main "$@"
```

---

## 📖 사용 가이드

### Unix/Linux 진단

```bash
# RedHat
cd 01.Unix서버/RedHat
./01.Unix서버_RedHat_run_all.sh

# Debian
cd 01.Unix서버/Debian
./01.Unix서버_Debian_run_all.sh

# AIX
cd 01.Unix서버/AIX
./01.Unix서버_AIX_run_all.sh

# HP-UX
cd 01.Unix서버/HP-UX
./01.Unix서버_HP-UX_run_all.sh

# Solaris
cd 01.Unix서버/Solaris
./01.Unix서버_Solaris_run_all.sh
```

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

### Windows 진단

```powershell
# Windows 서버
cd 02.Windows서버
.\02.Windows서버_run_all.ps1

# Windows PC
cd 07.PC
.\07.PC_run_all.ps1
```

### 웹서버 진단

```bash
# Apache
cd 03.웹서버/Apache
./03.웹서버_Apache_run_all.sh

# Nginx
cd 03.웹서버/Nginx
./03.웹서버_Nginx_run_all.sh
# Python 3이 있는 환경에서 CIIP_RUN_ALL_ARGUMENTS에 항목 ID별 인수 배열을 담은 JSON 파일을 지정할 수 있습니다.
# 예시 {"WEB-16":["/evidence/site.headers"],"WEB-22":["--required","404","--default","404","/evidence/404.http"]}
# WEB-08은 점검 범위의 경로별 유효 업로드 설정과 검토한 다운로드 상태를 사용합니다.
# CIIP_NGINX_DOWNLOAD_LIMIT=LIMITED bash WEB08_check.sh DEFAULT 8m
# WEB-11은 승인 경로를 한 줄에 하나씩 기록하고 실제 문서 루트를 인수로 지정합니다.
# CIIP_NGINX_APPROVED_ROOTS=/path/to/approved-roots.txt bash WEB11_check.sh /srv/site
# WEB-16은 가상 호스트별 2xx 및 4xx/5xx 응답 헤더 원문을 대조합니다.
# bash WEB16_check.sh site-a.headers site-b.headers
# WEB-22 응답 대조에는 Python 3과 승인 HTML 및 HTTP 응답 원문이 필요합니다.
# 분할 전송이나 압축이 적용된 응답은 아래처럼 다시 수집하고, 같은 가상 호스트의 오류 화면인지 확인합니다.
# curl --noproxy site.example --http1.0 -sS -i -H 'Accept-Encoding: identity' \
#   --resolve site.example:80:127.0.0.1 \
#   http://site.example/known-missing > response-404.http
# bash WEB22_check.sh --case 404 approved-404.html response-404.http --case 500 approved-500.html response-500.http

# Tomcat
cd 03.웹서버/Tomcat
./03.웹서버_Tomcat_run_all.sh
# WEB-16과 WEB-22는 Python 3이 있는 환경에서 실제 응답 증적을 전달해 판정합니다.
# bash WEB16_check.sh site.headers
# bash WEB22_check.sh --case 404 approved-404.html response-404.http --case 500 approved-500.html response-500.http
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
# WEB-16은 Python 3과 점검 범위의 모든 바인딩에 대한 응답 헤더 증적을 사용합니다.
$env:CIIP_IIS_RESPONSE_HEADERS = ConvertTo-Json -InputObject @('C:\evidence\site-a.headers', 'C:\evidence\site-b.headers') -Compress
.\03.웹서버_IIS_run_all.ps1
# 여러 바인딩의 증적을 대조하려면 항목 스크립트에 파일 배열을 전달합니다.
.\WEB16_check.ps1 -HeaderPath @('C:\evidence\site-a.headers', 'C:\evidence\site-b.headers')
# WEB-12는 IIS 사이트와 가상 디렉터리 경로를 자동 조회합니다.
# 자동 조회가 불가능하면 IIS 관리자에서 확인한 실제 경로를 직접 전달합니다.
.\WEB12_check.ps1 -PhysicalRoot @('C:\inetpub\wwwroot', 'D:\sites\assets')
```

### DBMS 진단

```bash
# MySQL
cd 08.DBMS/mysql
./08.DBMS_MySQL_run_all.sh

# PostgreSQL
cd 08.DBMS/postgresql
# D-17 기관 감사 DB와 쉼표로 구분한 스키마.테이블 목록 지정
CIIP_POSTGRESQL_AUDIT_DB=appdb \
  CIIP_POSTGRESQL_AUDIT_TABLES=audit.events,audit.archive \
  ./08.DBMS_PostgreSQL_run_all.sh
# 개별 실행에서도 감사 대상을 지정할 수 있습니다.
# CIIP_POSTGRESQL_AUDIT_DB=appdb bash D17_check.sh audit.events
# D-03은 기관 정책에 따라 CIIP_POSTGRESQL_PASSWORD_MAX_DAYS를 지정합니다.
# PostgreSQL 기본 SQL 문 기록이 필수인 경우 D-26에 CIIP_POSTGRESQL_REQUIRED_LOG_STATEMENT를 지정합니다.
# pgAudit로 감사하는 환경에서는 실제 감사 범위와 기록을 기관 정책과 대조합니다.
# D-26의 접속 대상 DB는 CIIP_POSTGRESQL_AUDIT_DATABASE로 지정합니다. 기본값은 postgres입니다.
# D-26은 선택한 DB와 접속 역할에 적용된 log_statement 값과 출처를 보고합니다.
# DB·역할별 설정이 있으면 각 조합을 확인하고 실제 로그와 보관 정책을 대조합니다.

# Oracle
cd 08.DBMS/Oracle
# D-02 승인 계정 증적이 있을 때 대상 서비스의 계정명을 한 줄에 하나씩 기록한 파일 지정
# export CIIP_ORACLE_APPROVED_ACCOUNTS=/absolute/path/to/approved-accounts.txt
# D-03 기관의 최대 비밀번호 사용 일수와 검증한 복잡도 함수 목록 지정
# export CIIP_ORACLE_PASSWORD_POLICY_MAX_DAYS=90
# export CIIP_ORACLE_PASSWORD_POLICY_APPROVED_FUNCTIONS=/absolute/path/to/approved-functions.txt
# D-04 승인된 관리자 권한을 계정 또는 역할별로 한 줄에 하나씩 지정
# 형식 예시 SYS|SYSTEM:SYSDBA, DBA_TEAM|ROLE:DBA (각각 별도 줄)
# export CIIP_ORACLE_APPROVED_ADMIN_GRANTS=/absolute/path/to/approved-admin-grants.txt
# D-17 승인된 감사 기록 소유자·접근 계정·역할을 한 줄에 하나씩 지정
# export CIIP_ORACLE_APPROVED_AUDIT_ACCOUNTS=/absolute/path/to/approved-audit-accounts.txt
# D-20, D-21은 각각 승인한 객체 소유자와 권한 재부여 주체를 한 줄에 하나씩 지정
# export CIIP_ORACLE_APPROVED_OBJECT_OWNERS=/absolute/path/to/approved-owners.txt
# export CIIP_ORACLE_APPROVED_GRANT_OPTION=/absolute/path/to/approved-grantees.txt
# D-25 벤더 보안 권고와 대조한 승인 빌드 번호 지정
# export CIIP_ORACLE_APPROVED_BUILD=<major.update.revision.increment.extension>
# D-26 전체 사용자에 적용할 필수 통합 감사 규칙을 한 줄에 하나씩 지정
# 목록은 UTF-8을 사용합니다. 파일 시작의 BOM 한 개와 CRLF 줄바꿈을 허용합니다.
# 형식 예시 CIIP_ACCESS|LOGON|YES|YES (정책명|작업|성공 감사|실패 감사)
# YES는 해당 결과의 감사가 필수임을, NO는 해당 결과의 감사 여부를 요구하지 않음을 뜻합니다.
# export CIIP_ORACLE_REQUIRED_AUDIT_RULES=/absolute/path/to/required-audit-rules.txt
./08.DBMS_Oracle_run_all.sh

# MSSQL
cd 08.DBMS/MSSQL
# D-02 승인된 서버 로그인 이름을 한 줄에 하나씩 지정
# export CIIP_MSSQL_APPROVED_LOGINS=/absolute/path/to/approved-logins.txt
# D-04 승인된 관리자 부여를 주체명|ROLE:sysadmin 또는 주체명|SYSTEM:CONTROL SERVER 형식으로 한 줄에 하나씩 지정
# export CIIP_MSSQL_APPROVED_ADMIN_GRANTS=/absolute/path/to/approved-admin-grants.txt
# D-06 로그인명<TAB>사용유형 증적 파일 지정 (INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN)
# export CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE=/absolute/path/to/login-usage.tsv
./08.DBMS_MSSQL_run_all.sh
```

Oracle `D-14`는 Oracle 서버에서 실행하고 주요 파일 목록을 모두 조회할 수 있는 서비스에 연결합니다. `TNS_ADMIN`을 지정할 때는 대상 설치의 네트워크 설정 디렉터리를 사용합니다. `D-15`는 `CIIP_ORACLE_LISTENER`로 지정한 리스너를 검사하며 기본값은 `LISTENER`입니다. 설정 파일의 수정 시각이 리스너 시작 시각과 같거나 더 최근이면 `수동진단`을 보고합니다. 재로드한 환경에서는 관리자가 적용 상태를 별도로 확인합니다. Oracle Free 23.26.3의 로컬 Docker에서 전체 26개 항목을 실행했고, 별도 리스너에서 설정 변경 직후의 `수동진단`과 재시작 후 설정과 권한에 따른 `양호` 및 `취약` 판정을 직접 확인했습니다.

MSSQL Bash 스크립트의 카탈로그 조회에는 `sqlcmd`가 필요합니다. `DB_HOST`와 `DB_PORT`에 대상 인스턴스의 주소와 포트를 지정합니다. 기본값은 `localhost:1433`입니다. 로컬 Docker에서 이름 해석으로 연결이 지연되면 `DB_HOST=127.0.0.1`로 설정하고 진단과 같은 인증 조건에서 `sqlcmd` 연결을 먼저 확인합니다. SQL 인증은 `DB_USER`를 지정하고 비밀번호를 `SQLCMDPASSWORD` 또는 `DB_PASSWORD` 환경 변수로 주입합니다. `DB_USER`를 생략하면 통합 인증을 사용합니다. 전체 카탈로그 가시성이 필요한 항목은 `sysadmin` 세션에서 조회합니다.

SQL Server 연결에는 클라이언트가 검증할 수 있는 서버 인증서를 사용합니다. 자체 서명 인증서를 사용하는 격리 로컬 시험에서만 `CIIP_MSSQL_TRUST_SERVER_CERT=1`을 지정하면 스크립트가 `sqlcmd -C`를 사용합니다. 연결 상태는 같은 옵션의 `sqlcmd`에서 `SELECT ORIGINAL_LOGIN();`으로 먼저 확인합니다.

- `D-14`에는 대상 Linux 호스트에서 확인한 주요 파일과 디렉터리의 절대 경로를 전달합니다. Windows 파일 및 레지스트리 ACL은 대상 호스트에서 확인합니다.
- `D-18`, `D-20`, `D-21`, `D-26`에는 대상 데이터베이스 이름을 첫 번째 인수로 전달합니다. 생략하면 `master`를 조회합니다. 사용자 데이터베이스마다 해당 항목을 실행합니다.
- Windows PowerShell의 `D-02`는 활성 서버 로그인 목록을 `CIIP_MSSQL_APPROVED_ACCOUNTS`로 지정한 UTF-8 파일과 대조합니다. 카탈로그와 대소문자까지 일치하는 로그인 이름을 한 줄에 하나씩 기록합니다.
- Windows PowerShell의 `D-04`는 서버의 지정 고정 관리자 역할 및 `CONTROL SERVER` 권한의 직접·상속 부여를 승인 목록과 대조합니다. `CIIP_MSSQL_APPROVED_ADMIN_GRANTS`에 해당 인스턴스의 UTF-8 파일을 지정합니다. 예를 들어 `sa|ROLE:sysadmin` 또는 `계정명|SYSTEM:CONTROL SERVER`를 한 줄에 하나씩 기록합니다.
- Windows PowerShell의 `D-06`은 실행 중인 SQL Server 엔진 인스턴스 하나의 활성 로그인 카탈로그를 확인합니다. `CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE`에 해당 인스턴스의 `계정명<TAB>사용 유형` UTF-8 파일을 지정합니다. 사용 유형은 `INDIVIDUAL`, `SHARED`, `NON_INTERACTIVE`, `UNKNOWN`입니다. 계정명은 카탈로그와 정확히 일치해야 합니다.
- `D-25`는 `CIIP_MSSQL_APPROVED_BUILD`에 지정된 전체 빌드 번호와 실행 빌드를 비교합니다. 벤더 보안 권고와 기관 승인 내역을 확인한 빌드를 사용합니다.
- `D-26`은 감사 대상의 구성, 활성화 및 실행 상태와 해당 대상에 연결된 활성 감사 사양을 집계합니다. SQL Server 2022 로컬 검증에서는 테스트 이벤트가 감사 파일에 기록된 것을 별도로 확인했습니다.

Python 3 환경에서는 예를 들어 다음 내용을 `mssql-args.json`에 저장하고, `CIIP_RUN_ALL_ARGUMENTS=./mssql-args.json bash ./08.DBMS_MSSQL_run_all.sh`를 실행합니다. JSON과 텍스트 보고서는 `results/` 아래에 생성됩니다.

```json
{
  "D-14": ["/var/opt/mssql", "/var/opt/mssql/data/master.mdf"],
  "D-18": ["appdb"],
  "D-20": ["appdb"],
  "D-21": ["appdb"],
  "D-26": ["appdb"]
}
```


Windows SQL Server PowerShell 일괄 실행에서도 같은 JSON 형식을 사용합니다. D-14의 경로는 대상 Windows 호스트의 실제 경로로 지정합니다.

```powershell
$env:CIIP_RUN_ALL_ARGUMENTS = '.\mssql-windows-args.json'
.\run_all.ps1
```

```json
{"D-14":["D:\\SQL Data\\app.mdf","E:\\SQL Logs\\app.ldf"],"D-18":["App Database"]}
```

---

## 📄 라이선스

GNU Affero General Public License v3.0 (AGPL-3.0)

자세한 내용은 [LICENSE](LICENSE) 파일을 참조하세요.

---

## 🔗 관련 링크

- **공개 Scripts**: https://github.com/rebugui/KISA-CIIP-2026 (이 저장소)
- **KISA 공식 홈페이지**: https://www.kisa.or.kr

---

## 📞 지원

- **이슈 트래킹**: [GitHub Issues](https://github.com/rebugui/KISA-CIIP-2026/issues)
- **이메일**: uhyang03@gmail.com

---

## 🙏 감사의 말

- 오픈소스 보안 커뮤니티
- 모든 기여자분들

---

**버전**: 1.0.1
**최종 수정**: 2026-04-20
**호환성**: KISA CIIP 2026 가이드라인 준수

---

## 📝 Changelog

### v1.0.1 (2026-04-20)

**통합 리뷰 보고서 기반 점검 로직 수정** (CRITICAL 15건, HIGH 3건, MEDIUM 23건)

#### Unix 서버 (RedHat)
- **U-01**: no-setting 로직 수정 (sshd_config 파일 부재와 실제 설정값 구분)
- **U-03**: 임계값 수정 (`-gt 5` → `-gt 10`)
- **U-19**: 권한 임계값 수정 (`-gt 600` → `-gt 644`)
- **U-01~U-23**: `set -euo pipefail` 적용 (22개 스크립트)
- **U-27**: `.rhosts` 파일 점검 로직 추가 (전체 사용자 대상)
- **U-37**: crontab 권한 검사 보완 (cron.allow/deny, at.allow/deny 추가)
- **U-52~U-58, U-64, U-66**: 9개 스크립트 가이드라인에 맞게 재작성
  - U-52: Telnet 서비스, U-53: FTP 배너, U-54: 암호화 FTP, U-55: FTP shell 제한
  - U-56: FTP 접근 제어, U-57: ftpusers, U-58: SNMP 서비스
  - U-60: SNMP Community String 복잡성 검증 추가
  - U-63: sudoers 권한 기준 640으로 수정
  - U-64: 주기적 보안 패치, U-66: 시스템 로깅 설정

#### Unix 서버 (Debian, Solaris, HP-UX, AIX)
- **Debian U-19**: 권한 비교 로직 수정 (`= "644"` → `-le 644`)
- **U-48**: 4개 플랫폼 SMTP expn/vrfy 점검 로직으로 재작성

#### Windows 서버
- **W-47, W-48**: 예외 처리 수정 (`-ErrorAction Stop` → `SilentlyContinue`)

#### PC
- **PC-13**: 제3자 백신 업데이트 날짜 확인 로직 추가
- **PC-14**: 제3자 백신 실시간 감시 확인 로직 추가
- **PC-15**: 제3자 방화벽 확인 로직 추가

#### DBMS (MySQL)
- **D-04**: 관리자 권한 점검 로직으로 재작성 (Super_priv, Grant_priv)
- **D-08**: 해시 알고리즘 검증 로직으로 수정 (SHA-256+ 확인)
