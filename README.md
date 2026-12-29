# KISA CIIP 2026 · 인프라 취약점 진단 스크립트

KISA의 **2026년 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드**에 따라 서버, PC, 웹 서비스, DBMS의 보안 설정을 점검합니다. 플랫폼별로 전체 항목을 실행하거나 한 항목만 다시 확인할 수 있습니다. 보고서에는 항목 코드와 판정 근거가 함께 남습니다.

[KISA 가이드 PDF 다운로드 페이지](https://www.kisa.or.kr/2060204/form?lang_type=KO&postSeq=22) · [점검 대상](#점검-대상) · [결과 해석](#결과-해석) · [오류 제보](https://github.com/rebugui/KISA-CIIP-2026/issues) · [AGPL-3.0](LICENSE)

> **배포 상태** — 현재 `master`는 전수 재검토 중인 개발본입니다. 공식 버전은 [GitHub Releases](https://github.com/rebugui/KISA-CIIP-2026/releases)에 게시할 때 부여합니다. 점검 이력을 추적할 수 있도록 사용한 커밋 SHA를 보고서와 함께 보관하세요.

> **v0.10.0 사용자는 Solaris `U-12`를 다시 확인하세요.** 이 버전은 관리자 계정 수로 세션 종료 시간을 잘못 판정했습니다. 기존 결과를 폐기하고 로그인 셸의 원본 설정과 실제 적용 여부를 확인하세요. 현재 `master`에서는 이 항목을 수동진단(`MANUAL`)으로 남깁니다.
>
> `master`에서는 Windows Server `W-29`·`W-31`과 IIS `WEB-14`의 누락된 숫자, Tomcat `WEB-10`의 미확인 건수, Debian·RedHat `U-35`의 전체 행 수 표기도 바로잡았습니다. 이 6개 항목의 판정 조건은 그대로입니다. **기존 ZIP에는 위 수정이 포함되지 않습니다.**

## 빠른 시작

1. 작업 PC에서 [저장소 ZIP](https://github.com/rebugui/KISA-CIIP-2026/archive/refs/heads/master.zip)을 내려받아 압축을 풉니다.
2. 점검 권한이 있는 장비에 **해당 플랫폼 폴더 전체**를 복사합니다. 개별 항목을 실행할 때도 폴더 안의 `lib/`가 필요합니다.
3. 담당자가 복사한 폴더에서 터미널을 열고 아래 명령 중 하나를 실행합니다. 증적이 준비되지 않은 질문은 Enter로 건너뛸 수 있습니다.

| 복사할 폴더 | 실행 환경 | 개별 점검 | 전수 실행 |
| --- | --- | --- | --- |
| `01.Unix서버/Debian/` | Bash | `bash ./U01_check.sh` | `bash ./01.Unix서버_Debian_run_all.sh` |
| `02.Windows서버/` | PowerShell | `.\W01_check.ps1` | `.\02.Windows서버_run_all.ps1` |
| `07.PC/` | PowerShell | `.\P01_check.ps1` | `.\07.PC_run_all.ps1` |
| `08.DBMS/MSSQL/` | Bash | `bash ./D25_check.sh` | `bash ./08.DBMS_MSSQL_run_all.sh` |
| `08.DBMS/MSSQL/` | PowerShell | `.\D25_check.ps1` | `.\run_all.ps1` |

다른 플랫폼에서는 파일명이 `run_all.sh` 또는 `run_all.ps1`로 끝나는 실행기를 사용하세요. Debian에서 폴더명이 깨지면 빈 폴더에서 `LC_ALL=C.UTF-8 unzip KISA-CIIP-2026-master.zip`으로 다시 압축을 풀어 주세요.

## 점검 대상

**20개 플랫폼 · 개별 스크립트 728개 · 전수 실행기 21개**를 제공합니다. MSSQL은 Bash와 PowerShell 구현을 각각 집계합니다. 아래 숫자는 구현된 항목 수이며 실제 제품별 검증 범위는 다릅니다.

| 분류 | 플랫폼별 항목 수 | 실행 환경 |
| --- | --- | --- |
| [Unix 서버](01.Unix서버/) | Debian, RedHat, AIX, HP-UX, Solaris 각 67개 | Bash |
| [Windows Server](02.Windows서버/) · [Windows PC](07.PC/) | 서버 64개, PC 18개 | PowerShell |
| [웹 서비스](03.웹서버/) | Apache, Nginx, Tomcat, IIS 각 26개 · JEUS 18개 · WebtoB 20개 | IIS는 PowerShell, 나머지는 Bash |
| [DBMS](08.DBMS/) | MySQL, PostgreSQL, Oracle 각 26개 · MSSQL 실행 환경별 26개 · Altibase 16개 · Tibero 16개 · CUBRID 7개 | Bash, MSSQL은 PowerShell도 제공 |

[Unix 점검 안내](docs/unix.md) · [웹 서비스 설정 및 증적](docs/web.md) · [DBMS 연결 및 권한](docs/dbms.md) · [CUBRID 계정 증적](docs/dbms.md#cubrid-계정-증적-수집)

JEUS는 XML 판독 도구인 `xsltproc`가 없으면 해당 설정을 수동진단으로 남깁니다. WebtoB는 Bash와 awk로 설정을 읽습니다. DBMS에서 증적을 직접 수집하려면 제품 클라이언트와 읽기 권한이 필요할 수 있습니다.

<details>
<summary>제품별 시험 이력과 남은 검증 범위</summary>

아래 결과는 시험 당시 코드와 환경에 한정됩니다. 현재 개발본의 모든 구성에서 판정이 검증된 것은 아닙니다.

| 대상 | 확인한 범위와 한계 |
| --- | --- |
| Windows PC | [시험 당시 커밋 `7d6d3aa`](https://github.com/rebugui/KISA-CIIP-2026/commit/7d6d3aa80b1edb88ef1be7fdbe39c83853f53044)에서 Windows 10 Pro와 Windows 11 Enterprise 평가판의 관리자·표준 사용자로 각각 18개 항목을 실행했습니다. 이후 변경된 보고서 모듈은 두 운영체제에서 재검증이 필요합니다. |
| AIX·HP-UX·Solaris | 각 운영체제에서 기본 명령의 출력과 권한별 판정을 대조하는 작업이 남아 있습니다. |
| Altibase·CUBRID | Altibase 7.2.0.0.0과 CUBRID 10.1.8·10.2.19·11.4.7에서 실행 중인 DB의 개별·전수 결과를 대조했습니다. |
| JEUS·WebtoB·Tibero | JEUS·WebtoB는 설정 사본과 HTTP 응답, Tibero는 설치 빌드와 DBA 제출 자료를 사용했습니다. 세 제품 모두 실행 중인 제품과의 판정 대조가 남아 있습니다. |

</details>

## 결과 해석

점검은 명령이 끝날 때까지 기다립니다. 응답이 없거나 점검이 너무 오래 걸리면 `Ctrl+C`로 중단하세요. 중단 시 아직 저장하지 않은 결과는 남지 않을 수 있습니다.

점검이 끝나면 플랫폼 폴더의 `results/tmp/`에서 이번 실행의 임시 파일을 지우고 폴더가 비면 폴더도 지웁니다. 다른 사용자가 폴더를 소유한 경우에는 `results/tmp-<계정 식별자>/`를 사용할 수 있습니다. 파일 권한을 제한할 수 없는 저장 장치에서는 보고서와 임시 파일 모두 다른 사람이 읽을 수 있으므로 접근이 제한된 위치에서 실행하세요.

플랫폼 폴더의 `results/`에서 TXT 요약과 JSON 상세 보고서를 확인하세요. 전수 실행 후에는 먼저 `error_items`를 확인합니다. 0보다 크면 `execution_errors`에서 실패 원인을 찾아 해당 항목을 다시 실행하세요.

| 판정 | 확인할 내용 |
| --- | --- |
| `GOOD` · 양호 | 수집된 증적이 해당 항목의 양호 기준을 충족합니다. |
| `VULNERABLE` · 취약 | 보고서의 근거와 대상 설정을 대조한 뒤 조치합니다. |
| `MANUAL` · 수동진단 | 필요한 권한, 유효 설정 또는 기관 승인 기록을 확인해 판정을 마무리합니다. |
| `N/A` · 해당 없음 | 대상 환경이 항목의 적용 범위에서 제외되는 사유를 확인합니다. |

- **판정 확인** · JSON에서 `item_id`로 항목을 찾아 `final_result`와 `inspection.summary`를 읽습니다. TXT에 생략된 명령 출력은 JSON의 `command_result`에서 확인하고 `guideline`의 기준과 대조합니다.
- **후속 인터뷰** · `operator_statement`에는 담당자 답변이 기록됩니다. `operator_statement_status`에서 입력 종료·건너뜀·미질문 여부를 확인하고, 원본 증적을 확인할 때까지 진술만 있는 항목은 `MANUAL`로 유지합니다.
- **재점검** · `previous_inspection_id`와 이전 보고서의 `inspection_id`를 대조해 같은 대상과 항목의 이력을 확인합니다.

> **보고서 보호** — 호스트명, 계정명, 내부 경로와 담당자 답변이 포함될 수 있습니다. 플랫폼 폴더를 다른 장비로 전달하거나 공유할 때는 `results/`를 제외하세요. 플랫폼만 복사하면 저장소 루트의 `.gitignore`는 따라가지 않습니다.

## 프로젝트 배경과 오류 제보

진단 도구를 직접 마련하기 어려운 중소기업 보안 담당자, 인프라 점검을 겸임하는 실무자, 여러 고객사를 지원하는 보안 전문기업을 위해 공개했습니다. 통합 스크립트에서 오류를 추적하기 어려웠던 현장 경험을 바탕으로 파일을 플랫폼과 항목별로 나눴습니다. 같은 항목에서 문제가 생긴 담당자들이 재현 조건과 수정 결과를 공유할 수 있습니다.

오탐·미탐이나 실행 오류는 [GitHub Issues](https://github.com/rebugui/KISA-CIIP-2026/issues)에 등록해 주세요.

- **제목 예시** · `[Debian][U-01] 설정 변경 후에도 이전 판정이 유지됨`
- **본문** · 제품 버전, 사용한 커밋 SHA 또는 공식 배포본 파일명, 실행 권한과 방법, 기대 판정과 근거, 실제 결과
- **첨부 자료** · 재현에 필요한 부분만 발췌하고 고객사명, 호스트명, 계정명, 인증 정보를 가려 주세요.
