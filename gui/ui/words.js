// 핵심 기능이 내는 값을 화면에 쓰는 말로 바꾼다.

export const PROTOCOLS = { both: "TCP·UDP", tcp: "TCP", udp: "UDP" };

export const PROFILES = {
  domain: ["도메인 프로필", "회사 도메인에 연결했을 때"],
  private: ["개인 프로필", "집이나 믿는 네트워크"],
  public: ["공용 프로필", "카페나 공항 같은 네트워크"],
};

export const baseName = (path) =>
  path.replace(/[/\\]+$/, "").split(/[/\\]/).pop().normalize("NFC") || path;

/** 방화벽은 같은 경로를 소문자로, 한글을 자모로 나눠 내기도 한다. */
const plainPath = (path) => path.normalize("NFC").toLowerCase().replaceAll("\\", "/");
export const samePath = (a, b) => a != null && b != null && plainPath(a) === plainPath(b);

/** 앞말의 받침에 맞는 조사를 붙인다. 로마자는 끝소리를 어림한다. */
export function josa(word, pair) {
  const [closed, open] = pair.split("/");
  const last = word.at(-1) ?? "";
  const code = last.charCodeAt(0) - 0xac00;
  const hasFinal =
    code >= 0 && code < 11172 ? code % 28 > 0 : /[013678bcklmnpt]/i.test(last);
  return word + (hasFinal ? closed : open);
}

export const onOff = (on) => (on == null ? "확인 못 함" : on ? "켜짐" : "꺼짐");

const APP_STATES = {
  allowed: ["ok", "허용"],
  blocked: ["bad", "차단"],
  unlisted: ["sub", "등록 안 됨"],
  not_checked: ["warn", "확인 못 함"],
};
export const appState = (state) => APP_STATES[state];

/** 바깥에서 들어올 수 있는지. [모양, 말] */
export function reach({ verdict, checks }) {
  const blockAll = checks.some((c) => c.reason === "block_all");
  switch (verdict) {
    case "local_only":
      return ["sub", "바깥에서 접속 불가"];
    case "blocked_by_port_rule":
      return ["bad", "포트 규칙이 막음"];
    case "blocked_by_app_firewall":
      return ["bad", blockAll ? "모두 차단이 막음" : "앱 방화벽이 막음"];
    case "blocked_by_rule":
      return ["bad", blockAll ? "모두 차단이 막음" : "차단 규칙이 막음"];
    case "no_allow_rule":
      return ["bad", "허용 규칙 없음"];
    case "firewall_not_cause":
      return ["ok", "열림"];
  }
  const missing = checks.find((c) => c.state === "not_checked");
  if (missing?.name === "pf") return ["warn", "포트 규칙 확인 안 함"];
  if (missing?.reason === "not_registered") return ["warn", "앱 방화벽 목록에 없음"];
  if (missing?.name === "app_firewall") return ["warn", "앱 방화벽 확인 못 함"];
  return ["warn", "확인 못 함"];
}

export const isBlocked = (row) => reach(row.diagnosis)[0] === "bad";

export function address({ local_only, addresses }) {
  if (local_only) return "이 컴퓨터만";
  if (addresses.some((a) => ["*", "0.0.0.0", "::", "[::]"].includes(a))) return "모든 주소";
  const [first, ...others] = addresses;
  return others.length > 0 ? `${first} 외 ${others.length}개` : first;
}

/** 방화벽 API가 줄여 내는 이름. 윈도우 설정과 PowerShell에서 보이는 이름으로 바꾼다. */
const PORT_NAMES = { Ply2Disc: "PlayToDiscovery", IPHTTPS: "IPHTTPSIn" };
export const portText = (ports) =>
  ports
    .split(",")
    .map((port) => PORT_NAMES[port] ?? port)
    .join(", ");

/** 켜고 끄는 변경의 이름 */
export function toggleName({ action, target }) {
  if (action === "block_all_set") return "모두 차단";
  if (action === "stealth_set") return "은신 모드";
  return target.profile ? PROFILES[target.profile][0] : "앱 방화벽";
}

/** 맥의 세 스위치 가운데 그 변경이 바꾸는 것의 값 */
export const switchValue = ({ action }, state) =>
  ({ block_all_set: state.block_all, stealth_set: state.stealth })[action] ?? state.enabled;

/** 변경의 대상 */
export function subject({ action, target }) {
  if (target.port) return `${target.port}번`;
  if (target.path) return baseName(target.path);
  if (target.rules) return `차단 규칙 ${target.rules.length}개`;
  if (action === "undo") return `기록 ${target.record}번`;
  return toggleName({ action, target });
}

/** 단추와 제목에 쓰는 짧은 말 */
export function actionName(change) {
  const verbs = {
    port_open: "열기",
    port_close: "닫기",
    app_allow: "허용",
    app_block: "차단",
    rule_disable: "끄기",
    undo: "되돌리기",
  };
  return `${subject(change)} ${verbs[change.action] ?? (change.target.enabled ? "켜기" : "끄기")}`;
}

export function doneText(change) {
  const verbs = {
    port_open: "열었습니다",
    port_close: "닫았습니다",
    app_allow: "허용했습니다",
    app_block: "차단했습니다",
    rule_disable: "껐습니다",
    undo: "되돌렸습니다",
  };
  const verb = verbs[change.action] ?? (change.target.enabled ? "켰습니다" : "껐습니다");
  return `${josa(subject(change), "을/를")} ${verb}.`;
}

/** 기록과 미리보기에 든 상태. [모양, 말] */
export function stateWords(state, windows) {
  if (state == null) return ["sub", "확인 안 함"];
  // 맥은 하나를 바꾸면 다른 스위치도 함께 바뀌어 셋을 다 적는다.
  if ("stealth" in state)
    return ["", `앱 방화벽 ${onOff(state.enabled)}, 모두 차단 ${onOff(state.block_all)}, 은신 모드 ${onOff(state.stealth)}`];
  if ("enabled" in state) return ["", onOff(state.enabled)];
  if ("app" in state) {
    if (windows && state.app === "unlisted") return ["sub", "이 앱의 규칙 없음"];
    return appState(state.app);
  }
  if (state.blocked) return ["bad", "막힘"];
  if (!windows) return ["ok", "열림"];
  return state.rules.length ? ["ok", "허용 규칙 있음"] : ["sub", "이 앱의 규칙 없음"];
}

const RECORD_ERRORS = {
  auth_failed: "인증을 받지 못함",
  verify_failed: "확인한 값이 다름",
  changed_elsewhere: "다른 곳에서 바뀜",
  protected_target: "보호 대상",
};

export function recordState({ status, error, action }) {
  switch (status) {
    case "applied":
      return ["ok", "적용됨"];
    case "undone":
      return ["sub", "되돌림"];
    case "expired":
      return ["sub", action === "port_open" ? "재부팅으로 끝남" : "재부팅으로 풀림"];
    case "running":
      return ["now", "진행 중"];
    case "pending":
      return ["warn", error ? "확인 필요(끝났는지 모름)" : "확인 필요(도중에 멈춤)"];
  }
  return ["warn", error ? `실패(${RECORD_ERRORS[error] ?? error})` : "실패"];
}

/** 기록 시각 `2026-12-22T10:15:00+09:00`에서 `12-22 10:15` */
export const shortTime = (time) => time.slice(5, 16).replace("T", " ");

/** 원인 찾기 단계 하나. [이름, 모양, 상태, 설명] */
export function explain(check, port, diagnosis) {
  const names = {
    listener: "연결 대기",
    pf: "포트 규칙(pf)",
    app_firewall: "앱 방화벽",
    profile: "프로필",
    block_rule: "차단 규칙",
    allow_rule: "허용 규칙",
  };
  const states = {
    ok: ["ok", "정상"],
    blocked: ["bad", "막음"],
    not_checked: ["warn", "확인 못 함"],
  };
  const program = check.program ? baseName(check.program) : "프로그램";
  const sources = [...new Set(check.sources ?? [])].join(", ");
  const reasons = {
    no_listener: "이 포트에서 기다리는 프로그램이 없음",
    local_only: `${josa(program, "이/가")} 이 컴퓨터 안에서만 받음`,
    pf_off: "포트 규칙 기능이 꺼져 있음",
    unparsed_rules: "뜻을 확신하지 못한 규칙이 있음",
    firewall_off: "꺼져 있어 막지 않음",
    block_all: "모두 차단이 켜져 있음",
    unknown_output: "시스템의 답을 읽지 못함",
    unknown_program: "기다리는 프로그램을 알 수 없음",
    not_registered: `${josa(program, "이/가")} 앱 방화벽 목록에 없음`,
    group_policy: "그룹 정책이 있어 실제 값과 다를 수 있음",
    conditional_rules: `조건이 붙은 규칙이 있음: ${sources}`,
    unreadable_rules: `읽지 못한 규칙이 있음${sources && `: ${sources}`}`,
    allowed_by_default: "기본값이 허용임",
    no_allow_rule: "맞는 허용 규칙이 없음",
    needs_admin:
      check.name === "pf" ? "관리자 권한 필요" : "다른 사용자의 프로그램일 수 있음",
  };
  const plain = {
    listener: `${josa(program, "이/가")} 기다림`,
    pf: check.state === "blocked" ? `막는 곳: ${sources}` : `${port}번을 막는 규칙 없음`,
    app_firewall: check.state === "blocked" ? `${josa(program, "이/가")} 차단으로 등록됨` : "허용",
    profile: "켜짐, 규칙이 적용됨",
    block_rule: check.state === "blocked" ? sources : "맞는 차단 규칙 없음",
    allow_rule: sources,
  };
  const useless =
    check.name === "allow_rule" && check.state === "ok" && diagnosis.verdict === "blocked_by_rule";
  const [look, word] = useless ? ["sub", "효과 없음"] : states[check.state];
  const text = useless ? "있어도 차단이 우선함" : (reasons[check.reason] ?? plain[check.name]);
  return [names[check.name], look, word, text];
}

/** 원인 찾기 결론. [모양, 결론, 덧붙임] */
export function conclusion({ verdict, checks }) {
  const check = (name) => checks.find((c) => c.name === name);
  const blockAll = checks.some((c) => c.reason === "block_all");
  if (blockAll && ["blocked_by_app_firewall", "blocked_by_rule"].includes(verdict))
    return ["bad", "모두 차단이 켜져 있어 들어오는 연결을 막고 있습니다.", "허용한 앱도 함께 막힙니다."];
  switch (verdict) {
    case "no_listener":
      return [
        "bad",
        "이 포트에서 기다리는 프로그램이 없습니다.",
        "프로그램이 켜져 있는지, 포트 번호가 맞는지 확인하세요.",
      ];
    case "local_only":
      return [
        "bad",
        "프로그램이 이 컴퓨터 안에서 오는 접속만 받습니다.",
        "방화벽이 아니라 그 프로그램의 설정에서 받는 주소를 바꿔야 합니다.",
      ];
    case "blocked_by_port_rule":
      return ["bad", "포트 규칙이 이 포트를 막고 있습니다.", "앱을 허용하는 것으로는 풀리지 않습니다."];
    case "blocked_by_app_firewall": {
      const name = josa(baseName(check("app_firewall").program ?? "이 프로그램"), "을/를");
      return [
        "bad",
        `앱 방화벽이 ${name} 막고 있습니다.`,
        "포트를 여는 것으로는 풀리지 않습니다. 앱을 허용해야 합니다.",
      ];
    }
    case "blocked_by_rule":
      return [
        "bad",
        `차단 규칙 ${check("block_rule").rules.length}개가 막고 있습니다.`,
        "허용 규칙을 더해도 열리지 않습니다. 차단 규칙을 꺼야 합니다.",
      ];
    case "no_allow_rule":
      return ["bad", "이 포트를 허용하는 규칙이 없습니다.", "윈도우는 허용하지 않은 연결을 막습니다."];
    case "firewall_not_cause":
      return [
        "ok",
        "이 컴퓨터의 방화벽은 원인이 아닙니다.",
        "공유기의 포트 전달 설정, 통신사나 회사 네트워크의 차단은 이 앱이 확인하지 못합니다.",
      ];
  }
  const needsPf = check("pf")?.reason === "needs_admin";
  return [
    "warn",
    "확인한 범위에서는 막은 곳이 없습니다.",
    needsPf
      ? "포트 규칙을 아직 보지 못했습니다. 읽으려면 관리자 인증이 필요합니다."
      : "아래에서 「확인 못 함」인 단계가 원인일 수 있습니다.",
  ];
}

/** 앱 밖에서 바뀐 것. 앞서 읽은 값과 견준다. */
export function differences(before, after) {
  const found = [];
  const compare = (name, old, now) => {
    if (old !== now) found.push(`${josa(name, "이/가")} ${old}에서 ${josa(now, "으로/로")} 바뀜`);
  };
  const toggles = ({ status }) =>
    status.profiles
      ? status.profiles.map((p) => [PROFILES[p.profile][0], onOff(p.enabled)])
      : [
          ["앱 방화벽", { on: "켜짐", off: "꺼짐" }[status.app_firewall.state] ?? "확인 못 함"],
          ["모두 차단", onOff(status.app_firewall.block_all)],
          ["은신 모드", onOff(status.app_firewall.stealth)],
        ];
  const now = toggles(after);
  toggles(before).forEach(([name, old], i) => compare(name, old, now[i][1]));
  const key = (app) => app.path ?? app.name;
  const apps = new Map(after.apps.items.map((app) => [key(app), app]));
  for (const app of before.apps.items) {
    const same = apps.get(key(app));
    if (same) compare(app.name, appState(app.state)[1], appState(same.state)[1]);
  }
  return found;
}
