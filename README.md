# KISA CIIP 2026 · 인프라 취약점 진단 스크립트

서버·PC·웹 서비스·DBMS의 보안 설정을 **2026년 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 가이드**에 따라 점검하는 공개 프로젝트입니다. 각 점검 결과에는 가이드 항목 코드, 판정, 판정에 사용한 근거를 함께 기록합니다.

**기준 문서** · [주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 다운로드 페이지](https://www.kisa.or.kr/2060204/form?lang_type=KO&postSeq=22) — KISA 공식 자료실의 첨부파일에서 PDF(8MB)를 내려받을 수 있습니다. 등록일은 2025년 12월 24일입니다.

## 배포 배경

이 프로젝트는 진단 스크립트를 구하거나 직접 개발하기 어려운 중소기업 보안 담당자, 인프라 점검을 겸임하는 일반 기업 실무자, 여러 고객사의 환경을 점검하는 보안 전문기업을 위해 시작했습니다. 각 조직이 같은 점검 도구를 사용할 수 있고, 판정이 나온 이유까지 직접 확인할 수 있도록 소스 코드를 공개합니다.

보안 컨설팅 현장에서는 모든 항목을 하나의 스크립트로 관리할 때 특정 운영체제에서 발생한 오탐을 추적하고, 수정한 항목만 다시 검증하기 어려웠습니다. 이 저장소는 **플랫폼과 가이드 항목 코드**를 기준으로 점검 파일을 나눕니다. 예를 들어 Debian의 `U-01`에서 예상과 다른 결과가 나오면 해당 파일만 실행해 원인을 확인할 수 있습니다. 정기 점검에는 같은 폴더의 일괄 실행기를 사용합니다.

## 빠른 시작

1. 작업 PC에서 [저장소](https://github.com/rebugui/KISA-CIIP-2026)의 **Code → Download ZIP**을 선택하거나 `git clone https://github.com/rebugui/KISA-CIIP-2026.git`을 실행하세요.
2. 점검 대상에 **해당 플랫폼 폴더 하나를 통째로** 복사하세요. 폴더 안의 `lib/`가 필요합니다. 예를 들어 Debian 서버에는 `01.Unix서버/Debian/`만 복사하면 됩니다.
3. 복사한 폴더에서 터미널을 열고 아래 예시 중 하나를 실행하세요. 개별 점검은 한 항목을 재확인할 때, 전수 실행은 해당 플랫폼의 모든 항목을 확인할 때 사용합니다.

| 복사한 폴더 | 실행 환경 | 개별 점검 | 전수 실행 |
| --- | --- | --- | --- |
| `Debian/` | Bash | `bash ./U01_check.sh` | `bash ./01.Unix서버_Debian_run_all.sh` |
| `07.PC/` | PowerShell | `.\P01_check.ps1` | `.\07.PC_run_all.ps1` |
| `MSSQL/` | Bash | `bash ./D25_check.sh` | `bash ./08.DBMS_MSSQL_run_all.sh` |
| `MSSQL/` | PowerShell | `.\D25_check.ps1` | `.\run_all.ps1` |

MSSQL은 `08.DBMS/MSSQL/` 안에 두 실행 환경의 파일이 함께 있습니다. 다른 플랫폼에서도 사용하는 셸에 맞춰 폴더 안에서 이름이 `run_all.sh` 또는 `run_all.ps1`로 끝나는 파일을 찾으세요.

Debian에서 ZIP을 풀었을 때 `01.Unix서버`가 `01.Unix#Uc11c#Ubc84`로 표시되면 빈 폴더에서 `LC_ALL=C.UTF-8 unzip KISA-CIIP-2026-master.zip`으로 다시 풀어 주세요.

JEUS·WebtoB·Tibero·CUBRID·Altibase 전수 실행기는 Bash로 동작합니다. JEUS 18개 항목은 Python 없이 실행됩니다. JEUS XML 자동 판독에는 xsltproc를 사용하며, 도구가 없으면 확인할 설정을 수동진단으로 기록합니다. WebtoB 20개 항목은 플랫폼 내부의 Bash·awk로 설정을 읽습니다. DB에서 증적을 직접 수집하려면 제품 클라이언트와 읽기 권한이 필요할 수 있습니다.

## 점검 대상

플랫폼별 구현을 합산해 개별 점검 스크립트 728개를 제공합니다. 표의 항목 수는 각 플랫폼에서 실행할 수 있는 점검 범위입니다.

| 분류 | 플랫폼별 항목 수 | 실행 환경 |
| --- | --- | --- |
| [Unix 서버](01.Unix서버/) | Debian, RedHat, AIX, HP-UX, Solaris 각 67개 | Bash |
| [Windows Server](02.Windows서버/) · [Windows PC](07.PC/) | 서버 64개, PC 18개 | PowerShell |
| [웹 서비스](03.웹서버/) | Apache, Nginx, Tomcat, IIS 각 26개 · JEUS 18개 · WebtoB 20개 | IIS는 PowerShell, 나머지는 Bash |
| [DBMS](08.DBMS/) | MySQL, PostgreSQL, Oracle 각 26개 · MSSQL 실행 환경별 26개 · Altibase 16개 · Tibero 16개 · CUBRID 7개 | Bash, MSSQL은 PowerShell도 제공 |

### 제품별 검증 범위

아래 기록은 시험 당시의 배포본에 해당합니다. 제품 버전과 설치 구성에 따라 확인할 수 있는 범위가 달라집니다.

| 대상 | 확인한 범위와 한계 |
| --- | --- |
| Windows PC | [시험 당시 커밋 `7d6d3aa`](https://github.com/rebugui/KISA-CIIP-2026/commit/7d6d3aa80b1edb88ef1be7fdbe39c83853f53044)에서 Windows 10 Pro와 Windows 11 Enterprise 평가판의 관리자·표준 사용자로 각각 18개 항목을 실행했습니다. 이후 변경된 보고서 모듈은 두 운영체제에서 재검증이 필요합니다. |
| AIX·HP-UX·Solaris | 각 운영체제에서 기본 명령의 출력과 권한별 판정을 대조하는 작업이 남아 있습니다. |
| Altibase·CUBRID | Altibase 7.2.0.0.0과 CUBRID 10.1.8·10.2.19·11.4.7에서 실행 중인 DB의 개별·전수 결과를 대조했습니다. |
| JEUS·WebtoB·Tibero | JEUS·WebtoB는 설정 사본과 HTTP 응답, Tibero는 설치 빌드와 DBA 제출 자료를 사용했습니다. 세 제품 모두 실행 중인 제품과의 판정 대조가 남아 있습니다. |

## 판정과 증적 해석

자료가 없으면 Enter로 질문을 건너뛸 수 있습니다. 실행한 플랫폼 폴더의 `results/`에서 JSON·TXT 보고서를 확인하세요.

- **판정 근거** — `item_id`로 항목을 찾고 `final_result`와 `inspection.summary`를 함께 읽으세요.
- **수동진단** — 간략 TXT에는 명령 결과가 생략됩니다. 같은 이름의 JSON에서 `inspection_id`로 기록을 찾고 `command_result`와 `guideline`의 양호·취약 기준을 대조하세요. 명령 결과가 비어 있으면 `inspection.summary`에서 필요한 원본 자료를 확인하세요.
- **후속 인터뷰** — `operator_statement`는 담당자 진술입니다. 원본 자료로 확인할 때까지 `MANUAL`로 유지하세요. `operator_statement_status`가 ‘입력 도중 종료’이면 답변이 일부만 저장됐습니다. ‘입력 건너뜀’은 담당자가 질문을 넘긴 경우이고, ‘미질문’은 앞선 입력 종료로 질문을 받지 못한 경우입니다. 추가 질문을 넘겨도 기존 진술은 남을 수 있습니다.
- **재점검** — `previous_inspection_id`를 이전 보고서의 `inspection_id`와 대조해 같은 대상·항목의 이력을 확인하세요.

| 판정 | 확인할 내용 |
| --- | --- |
| `GOOD` · 양호 | 수집된 증적이 해당 항목의 양호 기준을 충족합니다. |
| `VULNERABLE` · 취약 | 보고서의 근거와 대상 설정을 대조한 뒤 조치합니다. |
| `MANUAL` · 수동진단 | 필요한 권한, 유효 설정 또는 기관 승인 기록을 확인해 판정을 마무리합니다. |
| `N/A` · 해당 없음 | 대상 환경이 항목의 적용 범위에서 제외되는 사유를 확인합니다. |

전수 실행 후 JSON의 `error_items`가 0보다 크면 `execution_errors`에서 실패한 항목과 사유를 확인하세요. 해당 항목을 다시 실행하기 전까지 점검이 완료되지 않은 상태입니다. 보고서에는 호스트명, 계정명, 내부 경로와 담당자 진술이 포함될 수 있습니다. 실행한 폴더를 공유할 때는 `results/`를 제외하세요. 저장소 루트의 `.gitignore`는 `results/`를 기본적으로 제외합니다. 플랫폼 폴더만 따로 복사하면 이 규칙은 따라가지 않습니다.

## 제품별 실행 안내

- [Unix 권한·시각·로그 점검](docs/unix.md)
- [웹 서비스 설정과 HTTP 응답 증적](docs/web.md)
- [DBMS 연결·승인 목록·SQL 증적](docs/dbms.md)
- [CUBRID 계정 증적 수집](docs/dbms.md#cubrid-계정-증적-수집)

## 현장 제보와 개선

같은 항목이라도 제품 버전, 배포판, 실행 계정의 권한에 따라 수집되는 증적이 달라집니다. 오탐·미탐이나 실행 오류를 발견하면 가이드 항목 코드로 이슈를 남겨 주세요. 다른 담당자도 같은 조건을 재현하고 수정 결과를 확인할 수 있습니다. [GitHub Issues](https://github.com/rebugui/KISA-CIIP-2026/issues)

제목에는 **플랫폼과 항목 코드**를 적고, 본문에는 제품 버전, 실행 방법, 기대 판정과 그 근거, 실제 판정을 적어 주세요. 증적은 재현에 필요한 부분만 발췌하고 고객사명, 호스트명, 계정명, 인증 정보는 가려 주세요.

배포 및 이용 조건은 라이선스 파일에서 확인할 수 있습니다. [라이선스](LICENSE)
