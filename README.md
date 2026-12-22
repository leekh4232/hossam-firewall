# hossam-firewall

macOS와 Windows의 방화벽 상태를 보고 관리하는 터미널 앱

- 인자 없이 실행하면 대화형 메뉴, 인자를 주면 한 가지 일을 하고 JSON을 내는 명령
- 메뉴와 명령이 함께 쓰는 핵심 기능, 보호 목록, 변경 기록, 되돌리기

> 시제품임. 실제 방화벽에서 동작을 확인하지 않았고 릴리스도 없음

## 기능

- 상태 요약
- 접속이 안 되는 포트의 원인 찾기
- 포트 열기·닫기
- 앱 허용·차단
- 방화벽 켜기·끄기, 모두 차단·은신 모드(맥)
- 변경 기록과 한 건씩 되돌리기
- 원격 접속 포트와 앱의 보호 목록

## 빌드

Rust 1.100 이상이 필요함

```sh
cargo build --release
```

실행 파일은 `target/release/hossam-firewall`에 생김. GitHub Actions의 Build 실행마다 맥 Apple Silicon, 맥 Intel, 윈도우 실행 파일도 올라감

## 명령

| 명령 | 하는 일 | 바꿈 |
|:--|:--|:--|
| `hossam-firewall` | 대화형 메뉴 | |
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

막으면 원격으로 다시 들어오지 못하는 포트와 앱의 목록임. SSH 22번과 원격 데스크톱 3389번은 늘 들어 있고, 나머지는 첫 실행 화면이나 메뉴의 설정에서 등록함

- 메뉴: 경고 뒤 포트 번호나 앱 이름을 다시 입력해야 진행
- 명령: 보호 대상을 막는 변경 거절, 목록 바꾸기 불가

## 주의

- 윈도우에서 넣은 규칙은 `--keep`이 없어도 재부팅 뒤에 남음
- 맥에서 `--with-pf` 없이 본 결과에는 포트 규칙과 다른 사용자의 프로그램이 빠짐
- 공유기의 포트 전달과 통신사 차단은 확인하지 못함

## 문서

- [설계](docs/DESIGN.md)
- [화면 시안](docs/mockup/index.html)
