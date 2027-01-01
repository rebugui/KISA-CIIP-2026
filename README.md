<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/ciip-logo-dark.svg">
    <img src="docs/images/ciip-logo-light.svg" alt="CIIP" width="880">
  </picture>
</p>

<h1 align="center">KISA CIIP 2026 인프라 취약점 진단 스크립트</h1>

<p align="center">
  2026년 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드를<br>
  서버, PC, 웹 서비스, DBMS에서 바로 실행할 수 있는 점검 스크립트로 옮겼습니다.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platforms-20-59636e?style=flat-square&labelColor=24292f" alt="플랫폼 20개">
  <img src="https://img.shields.io/badge/checks-728-59636e?style=flat-square&labelColor=24292f" alt="점검 스크립트 728개">
  <img src="https://img.shields.io/badge/shell-Bash%20%C2%B7%20PowerShell-59636e?style=flat-square&labelColor=24292f" alt="Bash와 PowerShell">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-59636e?style=flat-square&labelColor=24292f" alt="AGPL-3.0"></a>
</p>

<p align="center">
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#점검-대상">점검 대상</a> ·
  <a href="#보고서">보고서</a> ·
  <a href="#판정-기준">판정 기준</a> ·
  <a href="#문서">문서</a> ·
  <a href="https://github.com/rebugui/KISA-CIIP-2026/issues">오류 제보</a>
</p>

---

## 주요 기능

- **항목마다 파일 하나.** 가이드의 항목 코드가 파일 이름입니다. 전체를 한 번에 실행하거나 조치한 항목만 다시 확인할 수 있습니다.
- **판정 근거까지 기록.** 문제가 된 계정, 파일, 권한, 주소의 이름과 실제로 실행한 명령, 그 출력을 보고서에 남깁니다.
- **TXT와 JSON을 함께 저장.** TXT는 사람이 읽고 JSON은 다른 도구에서 집계할 수 있습니다.
- **담당자 확인을 점검 중에 입력.** 자동으로 판정할 수 없는 항목은 상세 내용을 화면에 보여 주고 바로 답을 받습니다.
- **재점검 이력 연결.** 같은 대상과 항목을 다시 점검하면 이전 점검 ID를 함께 기록합니다.
- **설치 없이 실행.** 플랫폼 폴더만 복사하면 됩니다. 설정을 바꾸지 않고 읽어서 점검합니다.

## 빠른 시작

### 1. 내려받기

[저장소 ZIP](https://github.com/rebugui/KISA-CIIP-2026/archive/refs/heads/master.zip)을 받아 압축을 풀거나 Git으로 복제합니다.

```bash
git clone https://github.com/rebugui/KISA-CIIP-2026.git
```

### 2. 플랫폼 폴더 복사

점검할 장비에 **해당 플랫폼 폴더 전체**를 복사합니다. 한 항목만 실행할 때도 폴더 안의 `lib/`가 필요합니다.

### 3. 실행

복사한 폴더에서 터미널을 엽니다. Unix는 `root`, Windows는 관리자 권한으로 실행하면 권한 때문에 읽지 못하는 설정이 줄어듭니다.

**Linux·Unix (Bash)**

```bash
cd Debian

bash ./01.Unix서버_Debian_run_all.sh   # 전체 항목
bash ./U01_check.sh                    # U-01만
```

**Windows (PowerShell)**

```powershell
cd 02.Windows서버

.\02.Windows서버_run_all.ps1   # 전체 항목
.\W01_check.ps1                # W-01만
```

스크립트 실행이 차단되면 `Set-ExecutionPolicy -Scope Process Bypass`를 먼저 실행합니다. 지금 연 창에만 적용됩니다.

**DBMS**

접속 정보를 환경 변수로 지정하고 실행합니다. 변수 이름은 제품마다 다르며 [DBMS 안내](docs/dbms.md)에 정리돼 있습니다.

```bash
cd mysql

export DB_HOST=localhost DB_PORT=3306 DB_USER=audit_user
read -r -s -p '비밀번호: ' DB_PASSWORD
export DB_PASSWORD
bash ./08.DBMS_MySQL_run_all.sh
unset DB_PASSWORD
```

### 4. 결과 확인

보고서는 플랫폼 폴더의 `results/<날짜>/`에 저장됩니다. 답할 내용이 준비되지 않은 질문은 Enter로 건너뛸 수 있습니다.

> [!TIP]
> Debian에서 압축을 푼 폴더 이름이 깨지면 빈 폴더에서 `LC_ALL=C.UTF-8 unzip KISA-CIIP-2026-master.zip`으로 다시 풀어 주세요.

## 점검 대상

**20개 플랫폼, 점검 스크립트 728개, 전체 실행기 21개**를 제공합니다.

| 분류 | 플랫폼 | 항목 수 | 실행 환경 |
| --- | --- | ---: | --- |
| **Unix 서버** | [Debian](01.Unix서버/Debian/) · [RedHat](01.Unix서버/RedHat/) · [AIX](01.Unix서버/AIX/) · [HP-UX](01.Unix서버/HP-UX/) · [Solaris](01.Unix서버/Solaris/) | 각 67 | Bash |
| **Windows** | [Windows Server](02.Windows서버/) | 64 | PowerShell |
| | [Windows PC](07.PC/) | 18 | PowerShell |
| **웹 서비스** | [Apache](03.웹서버/Apache/) · [Nginx](03.웹서버/Nginx/) · [Tomcat](03.웹서버/Tomcat/) | 각 26 | Bash |
| | [IIS](03.웹서버/IIS/) | 26 | PowerShell |
| | [WebtoB](03.웹서버/WebtoB/) | 20 | Bash |
| | [JEUS](03.웹서버/JEUS/) | 18 | Bash |
| **DBMS** | [MySQL](08.DBMS/mysql/) · [PostgreSQL](08.DBMS/postgresql/) · [Oracle](08.DBMS/Oracle/) | 각 26 | Bash |
| | [MSSQL](08.DBMS/MSSQL/) | 26 | Bash, PowerShell |
| | [Altibase](08.DBMS/Altibase/) · [Tibero](08.DBMS/Tibero/) | 각 16 | Bash |
| | [CUBRID](08.DBMS/CUBRID/) | 7 | Bash |

MSSQL은 Bash와 PowerShell용을 각각 제공하므로 스크립트 수로는 52개입니다.

DBMS 설정을 직접 조회하려면 제품의 명령줄 클라이언트와 읽기 권한이 필요합니다. JEUS는 XML 설정을 읽을 때 `xsltproc`를 사용합니다.

## 보고서

항목마다 판정 설명, 현황, 실행한 명령과 출력, 가이드 기준을 한 블록으로 적습니다. 아래는 Debian `U-02` 결과의 일부입니다.

```text
============================================================
[U-02]비밀번호 관리 정책 설정
============================================================
[U-02-START]

비밀번호 복잡성 정책 미설정 (PAM 모듈 없음)

[현황]
- PAM 복잡성 모듈: 설정 없음 (/etc/pam.d/common-password /etc/pam.d/passwd)
- PASS_MAX_DAYS: 99999
- PASS_MIN_DAYS: 0
- 비밀번호 기억(/etc/pam.d/common-password): 설정 없음 또는 확인 불가

[실행 명령 및 결과]
$ grep -E '^[[:space:]]*PASS_(MAX|MIN)_DAYS[[:space:]]' /etc/login.defs
PASS_MAX_DAYS   99999
PASS_MIN_DAYS   0

[U-02-END]

[U-02]Result : VULNERABLE

[참고]
양호 기준: 비밀번호 관리 정책이 설정된 경우
취약 기준: 비밀번호 관리 정책이 설정되지 않은 경우
```

### 저장되는 파일

| 실행 | 파일 이름 |
| --- | --- |
| 한 항목 | `results/YYYYMMDD/<호스트>_<항목 ID>_result_<점검 ID>.txt`, `.json` |
| 전체 | `results/YYYYMMDD/<호스트>_<분류>_<플랫폼>_all_results_<실행 ID>.txt`, `.json` |

전체 실행 보고서에는 양호, 취약, 수동진단, 해당 없음, 진단 실패의 개수와 항목 목록이 함께 들어갑니다.

### JSON 주요 필드

| 필드 | 내용 |
| --- | --- |
| `item_id`, `final_result` | 항목 코드와 판정 |
| `inspection.summary` | 판정 설명 |
| `command`, `command_result` | 실행한 명령, 현황과 원본 출력 |
| `guideline` | 가이드의 목적, 위협, 양호·취약 기준, 조치 방법 |
| `operator_statement`, `operator_statement_status` | 담당자 답변과 입력 상태 |
| `inspection_id`, `previous_inspection_id` | 이번 점검과 직전 점검의 ID |
| `error_items`, `execution_errors` | 전체 실행에서 끝까지 실행하지 못한 항목 수와 원인 |

전체 실행을 마치면 `error_items`부터 확인하고, 0보다 크면 원인을 해결한 뒤 해당 항목만 다시 실행하세요.

## 판정 기준

| 판정 | 뜻 | 할 일 |
| --- | --- | --- |
| `GOOD` 양호 | 확인한 설정이 가이드의 양호 기준을 충족합니다. | 보고서를 보관합니다. |
| `VULNERABLE` 취약 | 취약 기준에 해당하는 설정을 확인했습니다. | 현황에 적힌 대상을 조치하고 그 항목을 다시 실행합니다. |
| `MANUAL` 수동진단 | 기관의 승인 여부나 추가 자료를 확인해야 합니다. | 판정 설명에 적힌 내용을 확인해 마무리합니다. |
| `N/A` 해당 없음 | 서비스가 없거나 가이드의 적용 대상이 아닙니다. | 판정 설명에서 제외된 이유를 확인합니다. |

- **확인한 사실로만 판정합니다.** 설정이 없는 것과 읽지 못한 것을 구분하고, 읽지 못했으면 양호로 판정하지 않습니다.
- **담당자의 답변만으로 양호가 되지 않습니다.** 답변은 보고서에 기록하고 판정은 설정과 제출 자료로 합니다.
- **승인이 필요한 항목은 승인 목록과 대조합니다.** 관리자 계정이나 권한은 기관이 승인한 목록을 파일로 지정하면 자동으로 비교합니다.

## 점검할 때 알아 둘 점

- **소요 시간.** 점검은 명령이 끝날 때까지 기다립니다. 중단하려면 `Ctrl+C`를 누르세요. 아직 저장하지 않은 결과는 남지 않을 수 있습니다.
- **임시 파일.** 점검 중에만 플랫폼 폴더의 `results/tmp/`를 사용하고 끝나면 이번 실행의 파일을 지웁니다. PowerShell 점검은 빈 `results/tmp/` 폴더를 남깁니다. 다른 사용자가 만든 폴더에서는 `results/tmp-<계정 식별자>/`를 사용할 수 있습니다.

> [!IMPORTANT]
> 읽은 값은 가리지 않고 원문으로 적습니다. 보고서에는 호스트명, 계정명, 내부 경로, 담당자 답변뿐 아니라 비밀번호 해시, 설정 파일에 적힌 비밀번호와 개인 키, SNMP 커뮤니티 이름, 환경 변수도 들어갈 수 있습니다. 접근이 제한된 위치에서 실행하고, 플랫폼 폴더를 다른 곳에 전달할 때는 `results/`를 빼세요.

## 문서

| 문서 | 내용 |
| --- | --- |
| [Unix 점검 안내](docs/unix.md) | 실행 계정, AIX·HP-UX·Solaris 준비 사항, 권한·시각·로그 항목의 자료 |
| [웹 서비스 안내](docs/web.md) | 제품별 설정 파일 지정, 응답 자료 수집, IIS 옵션 |
| [DBMS 안내](docs/dbms.md) | 제품별 접속 정보, 승인 목록 파일, DBA 제출 자료 |
| [KISA 상세가이드](https://www.kisa.or.kr/2060204/form?lang_type=KO&postSeq=22) | 점검 기준이 되는 원본 PDF |

## 품질 관리

- **가이드 대조.** 728개 스크립트의 점검 내용과 판정 기준을 가이드 원문과 하나씩 대조하고, 수정한 내용은 다른 검토자가 다시 확인했습니다.
- **회귀 시험.** 판정 코드를 고치면 전체 시험을 통과한 뒤에 올립니다. 최근 실행에서 1,847개가 통과하고 실패는 없었습니다.
- **제품 실행.** Apache 2.4, Nginx 1.31, Tomcat, MySQL 8.0·8.4, PostgreSQL 13~18, SQL Server 2022, Oracle 23을 실행해 양호와 취약 설정을 바꿔 가며 확인했습니다.

## 버전

`master`에는 가장 최근의 수정이 들어 있습니다. 점검 이력을 추적할 수 있도록 사용한 커밋 SHA를 보고서와 함께 보관하세요. 배포본은 [Releases](https://github.com/rebugui/KISA-CIIP-2026/releases)에 있습니다.

> [!WARNING]
> **v0.10.0으로 점검했다면 `master`로 다시 점검하세요.** 이후 전체 항목을 검토하면서 여러 판정을 바로잡았습니다. 특히 Solaris `U-12`는 세션 종료 시간을 잘못 판정했으므로 기존 결과를 사용하지 마세요.

## 참여와 오류 제보

진단 도구를 직접 마련하기 어려운 중소기업 보안 담당자, 인프라 점검을 겸하는 실무자, 여러 고객사를 지원하는 보안 전문기업을 위해 공개했습니다. 가이드를 바탕으로 만든 독립 오픈소스 프로젝트이며 KISA의 공식 배포물은 아닙니다.

오탐, 미탐, 실행 오류는 [GitHub Issues](https://github.com/rebugui/KISA-CIIP-2026/issues)에 등록해 주세요.

- **제목 예시:** `[Debian][U-01] 설정 변경 후에도 이전 판정이 유지됨`
- **본문:** 제품 버전, 사용한 커밋 SHA나 배포본 파일명, 실행 권한과 방법, 기대한 판정과 근거, 실제 결과
- **첨부 자료:** 재현에 필요한 부분만 올리고 고객사명, 호스트명, 계정명, 인증 정보는 가려 주세요.

## 라이선스

[GNU AGPL v3.0](LICENSE) · Copyright © 2026 Yang Uhyeok (양우혁)
