# hossam-firewall

macOS와 Windows의 방화벽 상태를 보고 관리하는 앱

- 사람이 쓰는 화면: Hossam Firewall 앱
- AI와 스크립트가 쓰는 명령: 한 가지 일을 하고 JSON을 내는 `hossam-firewall`
- 화면과 명령이 함께 쓰는 핵심 기능, 보호 목록, 변경 기록, 되돌리기

> 시제품임. 화면을 띄우는 것과 방화벽을 바꾸는 동작은 확인하지 않았고 릴리스도 없음

## 기능

- 상태 요약
- 접속이 안 되는 포트의 원인 찾기
- 포트 열기·닫기
- 앱 허용·차단
- 방화벽 켜기·끄기, 모두 차단·은신 모드(맥)
- 변경 기록과 한 건씩 되돌리기
- 원격 접속 포트와 앱의 보호 목록
- 불편한 점 보내기: 화면에서 쓴 글을 이 저장소의 공개 이슈로 등록

## 최소 요구

- 맥: macOS 13 이상, Apple Silicon이나 Intel
- 윈도우: Windows 10 이상 64비트, [WebView2 런타임](https://developer.microsoft.com/microsoft-edge/webview2/) 필요. Windows 11에는 들어 있음

## 화면

왼쪽 메뉴에서 상태, 원인 찾기, 포트, 앱, 방화벽, 변경 기록, 보호 목록을 고름

- 값을 읽는 때: 켤 때, 창으로 돌아올 때, 새로 고침을 누를 때
- 맥의 포트 규칙(pf): 「포트 규칙 읽기」를 누르고 관리자 인증을 받은 뒤에만 표시, 그 전에는 「확인 안 함」
- 바꿀 때마다 관리자 인증 한 번(맥은 macOS 인증 창, 윈도우는 사용자 계정 컨트롤)
- 밝은 모양과 어두운 모양: 시스템 설정을 따름
- 창을 닫으면 앱도 끝남. 트레이와 상주 기능 없음

### 불편한 점 보내기

왼쪽 메뉴 아래의 「불편한 점 보내기」에서 제목과 내용을 쓰고 전송하면 이 저장소에 공개 이슈로 등록됨. 앱은 이 기능을 쓸 때만 GitHub에 연결함

- 공개 범위: 제목과 내용, 보낸 GitHub 계정을 누구나 볼 수 있음. 비밀번호나 개인 정보는 적지 않아야 함
- 함께 보내는 정보: 앱 이름과 버전, 운영체제 이름과 버전. 방화벽 상태, 규칙, 앱 목록, 변경 기록은 보내지 않음
- 로그인: 처음 보낼 때 브라우저에서 GitHub 로그인 필요
- 로그인 정보 보관: 맥 키체인이나 윈도우 자격 증명 관리자. 쓸 수 없으면 앱이 켜져 있는 동안만 기억
- 쓰던 글: 등록에 성공할 때까지 이 컴퓨터의 앱 설정 폴더에 보관
- 명령(`hossam-firewall`)에는 없음

### 서명하지 않은 앱 열기

앱에 서명을 하지 않아 내려받은 앱을 운영체제가 막을 수 있음. 이 저장소의 Build 실행에서 받은 파일인지 먼저 확인해야 함

- 맥: 압축을 푼 뒤 `xattr -d -r com.apple.quarantine "Hossam Firewall.app"` 실행
- 윈도우: 「Windows의 PC 보호」 창에서 「추가 정보」, 「실행」 순서로 선택

## 빌드

Rust 1.100 이상이 필요하고, 화면은 Node.js도 필요함

```sh
# 명령
cargo build --release

# 화면
cd gui
npx @tauri-apps/cli@2.13.1 build --bundles app   # 맥
npx @tauri-apps/cli@2.13.1 build --no-bundle     # 윈도우
```

| 결과 | 위치 |
|:--|:--|
| 명령 | `target/release/hossam-firewall` |
| 맥 앱 | `target/release/bundle/macos/Hossam Firewall.app` |
| 윈도우 앱 | `target/release/hossam-firewall-gui.exe` |

GitHub Actions의 Build 실행마다 맥 Apple Silicon, 맥 Intel, 윈도우용 명령과 앱이 올라감

## 명령

| 명령 | 하는 일 | 바꿈 |
|:--|:--|:--|
| `hossam-firewall` | 도움말 | |
| `status [--with-pf]` | 상태 요약 | |
| `diagnose <포트> [--with-pf]` | 원인 찾기 | |
| `port list [--with-pf]` | 규칙과 연결 대기 포트 | |
| `port open <포트> [--proto tcp\|udp\|both] [--keep]` | 포트 열기 | ● |
| `port close <포트> [--proto tcp\|udp\|both] [--keep]` | 포트 닫기 | ● |
| `app list` | 앱 허용 목록 | |
| `app allow <경로>` / `app block <경로>` | 앱 허용·차단 | ● |
| `firewall on\|off [--profile domain\|private\|public]` | 방화벽 켜기·끄기 | ● |
| `firewall block-all on\|off` | 모두 차단(맥) | ● |
| `firewall stealth on\|off` | 은신 모드(맥) | ● |
| `history [--limit <수>] [--offset <수>]` | 변경 기록 | |
| `undo <기록 번호>` | 한 건 되돌리기 | ● |
| `protect list` | 보호 목록 보기 | |

- 맥의 `--with-pf`: 관리자 인증을 받아 포트 규칙(pf)까지 읽기
- `--keep`: 재부팅 뒤에도 유지, 없으면 재부팅까지
- 바꾸는 명령: 화면에 뜨는 관리자 인증 창에서 60초 안에 승인 필요

### 종료 코드

| 코드 | 뜻 |
|:--|:--|
| 0 | 성공 |
| 1 | 실행 실패 |
| 2 | 인자 오류 |
| 3 | 보호 목록 때문에 거절 |
| 4 | 인증 취소나 시간 초과 |
| 5 | 다른 곳에서 바뀌어 되돌리지 않음 |

## 보호 목록

막으면 원격으로 다시 들어오지 못하는 포트와 앱의 목록임. SSH 22번과 원격 데스크톱 3389번은 늘 들어 있고, 나머지는 앱의 보호 목록 화면에서 등록함. 등록하기 전에는 두 포트만 보호됨

- 화면: 보호 대상을 막으려면 포트 번호나 앱 이름을 다시 입력해야 진행
- 명령: 보호 대상을 막는 변경 거절, 목록 바꾸기 불가

## 주의

- 윈도우의 「재부팅까지」 규칙은 부팅 때 예약 작업이 지움. 빠른 시작이 켜져 있으면 「종료」 뒤 켜기로는 지워지지 않고 「다시 시작」이 필요함
- 읽지 못한 윈도우 규칙이나 속성은 `not_checked` 목록에 까닭과 함께 나옴. 규칙을 통째로 못 읽었거나 이 앱의 규칙을 다 읽지 못했으면 규칙을 바꾸지 않음
- SSH로만 접속한 맥에서는 바꿀 수 없음. 인증 창이 그 맥의 화면에 떠 화면 앞에서 승인해야 함. 보기는 됨
- 맥에서 `--with-pf` 없이 본 결과에는 포트 규칙과 다른 사용자의 프로그램이 빠짐
- 공유기의 포트 전달과 통신사 차단은 확인하지 못함

## 라이선스

누구나 무료로 쓸 수 있고, GNU Affero General Public License 3.0 이상(`AGPL-3.0-or-later`)으로 배포함. 전문은 [`LICENSE`](LICENSE)에 있음. 고친 판을 배포하거나 네트워크 서비스로 제공하면 그 소스 코드도 같은 라이선스로 공개해야 함

외부 라이브러리의 라이선스는 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)에 있음

## 문서

- [설계](docs/DESIGN.md)
- [화면 시안](docs/mockup/gui.html): 예시 값만 있음
- [이전 터미널 메뉴 시안](docs/mockup/index.html): 기록용
