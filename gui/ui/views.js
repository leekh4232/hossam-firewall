// 상태를 받아 화면 글을 만든다. 값을 읽거나 바꾸지 않는다.
// 주석의 G 번호는 docs/mockup/gui.html의 시안 번호다.

import { html } from "./html.js";
import {
  PROFILES,
  PROTOCOLS,
  actionName,
  address,
  appState,
  baseName,
  conclusion,
  explain,
  isBlocked,
  josa,
  onOff,
  portText,
  reach,
  recordState,
  samePath,
  shortTime,
  stateWords,
  subject,
  switchValue,
  toggleName,
} from "./words.js";

const PAGES = {
  status: "상태",
  find: "원인 찾기",
  ports: "포트",
  apps: "앱",
  firewall: "방화벽",
  history: "변경 기록",
  protect: "보호 목록",
};

const mark = ([look, text]) => html`<span class="${look}">${text}</span>`;

/** 단추. `data`는 data-* 속성으로 넣어 app.js의 처리기에 넘긴다. */
function button(text, act, { look = "", disabled = false, id = "", ...data } = {}) {
  data = Object.fromEntries(Object.entries(data).filter(([, v]) => v !== undefined));
  const attributes = Object.entries(data).map(([k, v]) => html` data-${k}="${String(v)}"`);
  return html`<button type="button" class="${look}" id="${id || `do-${act}-${Object.values(data).join("-")}`}" data-do="${act}"${attributes}${disabled && html` disabled`}>${text}</button>`;
}

const notice = (look, body, action) =>
  html`<div class="notice ${look}"><p>${body}</p>${action}</div>`;

/** 칸은 늘 한 줄이고 넘치면 말줄임이 된다. 글로 된 칸은 전체를 title로 보인다. */
const table = (heads, rows) => html`<div class="table"><table>
<thead><tr>${heads.map((h) => html`<th>${h}</th>`)}</tr></thead>
<tbody>${rows.map((cells) => html`<tr>${cells.map((c) => html`<td${typeof c === "string" && html` title="${c}"`}>${c}</td>`)}</tr>`)}</tbody>
</table></div>`;

const titled = (title, content) => html`<span title="${title}">${content}</span>`;

const steps = (rows) => html`<ol class="steps">${rows.map(
  ([name, look, word, text]) =>
    html`<li><span>${name}</span><span class="${look}">${word}</span><span>${text}</span></li>`,
)}</ol>`;

/** 차례대로 하는 일에서 `now`번째를 하는 중 */
const progress = (names, now, texts = {}) =>
  steps(
    names.map((name, i) => {
      if (i < now) return [name, "ok", "완료"];
      if (i === now) return [name, "now", "진행 중", texts[name]];
      return [name, "sub", "대기"];
    }),
  );

const empty = (title, text, actions) => html`<div class="empty"><strong>${title}</strong><p class="lines">${text}</p>
<div class="actions">${actions}</div></div>`;

const isWindows = (s) => (s.view?.platform ?? s.platform) === "windows";
const firewall = (s) => s.view?.firewall.Ok;
const protectedItems = (s) => s.view?.protect.Ok?.protected ?? [];
const untrusted = (s) => s.view && !["registered", "pending"].includes(s.view.protect.Ok?.setup);
export const pending = (s) => s.view?.protect.Ok?.setup === "pending";

const isProtectedPort = (s, port) => protectedItems(s).some((i) => i.port === port);
const isProtectedApp = (s, path) => protectedItems(s).some((i) => samePath(i.path, path));

export const root = (s) =>
  needsSetup(s) ? firstRun(s) : html`<div class="app">${side(s)}<main class="pane" id="pane">${pane(s)}</main></div>`;

/** 보호 목록을 등록하지도 건너뛰지도 않은 첫 실행이거나, 등록 화면을 직접 연 때 */
export const needsSetup = (s) => s.setup.open || (pending(s) && !s.skipped);

const side = (s) => html`<nav class="side" aria-label="기능">${Object.entries(PAGES).map(
  ([page, name]) =>
    html`<button type="button" id="side-${page}" data-do="go" data-page="${page}"${s.page === page && html` aria-current="page"`}>${name}${
      page === "protect" && html` <small id="side-pending"${!pending(s) && html` hidden`}>등록 안 함</small>`
    }</button>`,
)}<button type="button" id="side-feedback" data-do="feedback">불편한 점 보내기</button><button type="button" id="side-manual" data-do="feedback-page" data-page="manual">도움말</button></nav>`;

function head(s, text, actions) {
  const reading = s.reading?.slow;
  return html`<header class="head"><h1>${PAGES[s.page]}</h1><p>${reading ? "읽는 중" : text}</p>${
    reading ? button("멈추기", "stop") : actions
  }</header>`;
}

const refresh = () => button("새로 고침", "refresh");

function readTimes(s) {
  const pf = firewall(s)?.pf_read_at;
  return `${s.readAt ?? ""}에 읽음${pf ? ` · 포트 규칙 ${pf.slice(11, 16)}` : ""}`;
}

export function pane(s) {
  const page = { status, find, ports, apps, firewall: toggles, history, protect }[s.page];
  if (!s.view) return html`${head(s, "", refresh())}${s.reading ? reading(s) : stopped()}`;
  const error = s.view.firewall.Err;
  if (error && !["history", "protect"].includes(s.page)) return html`${head(s, "읽지 못함", refresh())}${unreadable(error)}`;
  return page(s);
}

// G37
const reading = (s) =>
  isWindows(s)
    ? progress(["프로필", "기다리는 포트", "규칙", "맞춰 보기"], s.reading.step, {
        규칙: "규칙이 많으면 시간이 걸립니다",
        "맞춰 보기": "규칙과 프로그램",
      })
    : progress(["방화벽 설정", "기다리는 포트", "앱 목록", "맞춰 보기"], s.reading.step);

const stopped = () =>
  empty("읽기를 멈췄습니다.", "아직 보여 줄 값이 없습니다.", button("다시 읽기", "refresh", { look: "main" }));

// G39
const unreadable = (error) =>
  error.code === "firewall_unavailable"
    ? empty(
        "Windows 방화벽 서비스가 멈춰 있습니다.",
        "상태를 읽을 수 없습니다. 윈도우의 「서비스」에서 Windows Defender Firewall을 시작한 뒤 다시 읽으세요.",
        button("다시 읽기", "refresh", { look: "main" }),
      )
    : empty(error.message, error.next ?? "", button("다시 읽기", "refresh", { look: "main" }));

// G38. 화면마다 필요한 안내 줄만 위에 둔다.
function notices(s, section) {
  const { changed, busy } = s;
  const unread = section?.not_checked ?? [];
  const rules = new Set(unread.map((u, i) => u.rule || i)).size;
  return html`${
    changed?.length > 0 &&
    notice(
      "warn",
      html`<strong>앱 밖에서 바뀌었습니다.</strong> ${changed[0]}${changed.length > 1 && ` 외 ${changed.length - 1}건`}. 새 값으로 보여 줍니다.`,
      button("확인", "seen"),
    )
  }${
    rules > 0 &&
    notice(
      "warn",
      html`<strong>일부만 읽었습니다.</strong> 규칙 ${rules}개의 내용을 읽지 못해 목록에서 뺐습니다.`,
      button("자세히", "unread", { section: s.page }),
    )
  }${
    busy &&
    notice(
      "",
      html`<strong>다른 변경이 진행 중입니다.</strong> 명령으로 시작한 변경이 끝난 뒤 다시 시도하세요.`,
      button("다시 시도", "again"),
    )
  }${
    untrusted(s) &&
    notice(
      "bad",
      html`<strong>보호 목록 파일을 믿을 수 없습니다.</strong> 일반 사용자가 고칠 수 있거나 내용이 깨졌습니다. 다시 등록할 때까지 막는 변경을 모두 잠급니다.`,
      button("다시 등록", "setup"),
    )
  }`;
}

const groupPolicy = (s) =>
  firewall(s).status.group_policy &&
  notice(
    "warn",
    "그룹 정책이 적용된 컴퓨터입니다. 아래는 이 컴퓨터의 설정값이며 실제로 적용된 값과 다를 수 있습니다.",
  );

const askPf = (s) =>
  !isWindows(s) &&
  !firewall(s).pf_read_at &&
  notice(
    "",
    "막은 포트를 보려면 포트 규칙(pf)을 읽어야 합니다. 관리자 인증을 한 번 받습니다.",
    button("포트 규칙 읽기", "read-pf"),
  );

/** 앱 밖에서 바꾼 규칙은 다시 읽어야 보인다. */
const rereadPf = (s) => !isWindows(s) && firewall(s).pf_read_at && button("포트 규칙 다시 읽기", "read-pf");

// G1~G3
function status(s) {
  const { status } = firewall(s);
  const off = (status.profiles ?? []).filter((p) => !p.enabled).map((p) => PROFILES[p.profile][0]);
  return html`${head(s, readTimes(s), html`${rereadPf(s)}${refresh()}`)}${notices(s)}${askPf(s)}${groupPolicy(s)}${
    off.length > 0 &&
    notice(
      "warn",
      `${josa(off.join(", "), "이/가")} 꺼져 있어 그 네트워크에서는 보호되지 않습니다.`,
      button("방화벽 열기", "go", { page: "firewall" }),
    )
  }<ul class="rows">${isWindows(s) ? status.profiles.map(profileRow) : macRows(status, firewall(s))}</ul>
<h2>연결을 기다리는 포트</h2>${waitingTable(s, false)}`;
}

const row = (name, text, value, more) =>
  html`<li><div>${name}${text && html`<p>${text}</p>`}</div>${value}${more}</li>`;

const toggleMark = (on, offLook = "sub") =>
  mark([on == null ? "warn" : on ? "ok" : offLook, onOff(on)]);

const profileRow = (p) =>
  row(PROFILES[p.profile][0], p.current && "지금 사용 중", toggleMark(p.enabled, "bad"));

const macEnabled = (status) => ({ on: true, off: false })[status.app_firewall.state];

function macRows(status, { pf_read_at }) {
  const { app_firewall, pf } = status;
  const closed = new Set(pf.blocked?.map((r) => r.port)).size;
  return [
    row("앱 방화벽", null, toggleMark(macEnabled(status), "bad")),
    row("모두 차단", null, toggleMark(app_firewall.block_all)),
    row("은신 모드", null, toggleMark(app_firewall.stealth)),
    row(
      "포트 규칙(pf)",
      closed > 0 && `닫은 포트 ${closed}개`,
      pf_read_at ? toggleMark({ on: true, off: false }[pf.state]) : mark(["warn", "확인 안 함"]),
    ),
  ];
}

/** 연결을 기다리는 포트를 프로그램을 아는 것과 모르는 것으로 나눈 표. 접을 수 있고 빈 섹션은 뺀다. */
function waitingSections(s, heads, cells) {
  const { items } = firewall(s).waiting;
  const sections = [
    ["known", "확인 가능한 프로그램", items.filter((w) => w.program)],
    ["unknown", "알 수 없는 프로그램", items.filter((w) => !w.program)],
  ];
  return sections.map(([key, name, found]) => {
    if (found.length === 0) return null;
    const folded = s.folded.includes(key);
    return html`<h3><button type="button" class="fold" id="fold-${key}" data-do="fold" data-section="${key}" aria-expanded="${String(!folded)}" aria-controls="waiting-${key}">${name} ${found.length}개</button></h3>
<div id="waiting-${key}"${folded && html` hidden`}>${table(heads, found.map(cells))}</div>`;
  });
}

function waitingTable(s, closable) {
  const { waiting } = firewall(s);
  const heads = ["포트", "프로토콜", "받는 주소", "프로그램", "바깥 접속", ""];
  const cells = (w) => [
    w.port,
    PROTOCOLS[w.protocol],
    titled(w.addresses.join(", "), address(w)),
    titled(programName(w), html`${programName(w)}${isProtectedPort(s, w.port) && html` <small>보호 포트</small>`}`),
    mark(reach(w.diagnosis)),
    w.diagnosis.verdict !== "local_only" &&
      (isBlocked(w)
        ? button("원인 보기", "diagnose", { port: w.port, protocol: w.protocol })
        : closable && button("닫기", "port", { op: "close", port: w.port, protocol: w.protocol })),
  ];
  return html`${
    waiting.state !== "ok" &&
    html`<p class="sub">${
      waiting.reason === "needs_admin"
        ? "다른 사용자나 시스템의 프로그램은 포트 규칙을 읽은 뒤에 보입니다."
        : "연결을 기다리는 포트를 읽지 못했습니다."
    }</p>`
  }${waiting.items.length > 0 ? waitingSections(s, heads, cells) : html`<p>연결을 기다리는 프로그램이 없습니다.</p>`}`;
}

const programName = (w) => (w.program ? baseName(w.program) : "알 수 없는 프로그램");

// G4~G8
function find(s) {
  const { port, result, at, error, busy } = s.find;
  const pf = firewall(s).pf_read_at;
  const subtitle = busy ? "검사하는 중" : at ? `${at}에 검사함${pf ? ` · 포트 규칙 ${pf.slice(11, 16)}` : ""}` : "어느 쪽이 접속을 막는지 차례로 봅니다";
  return html`${head(s, subtitle)}${notices(s)}
<form class="finder" data-form="find"><label for="find-port">접속이 안 되는 포트 번호</label>
<input id="find-port" type="text" inputmode="numeric" autocomplete="off" value="${port}"${error && html` aria-invalid="true"`}>
<button class="main" id="find-go"${busy && html` disabled`}>검사</button></form>
${error && html`<p class="bad" role="alert">${error}</p>`}${result ? findResult(s, result) : findList(s)}`;
}

function findList(s) {
  const cells = (w) => [
    w.port,
    PROTOCOLS[w.protocol],
    programName(w),
    button("검사", "diagnose", { port: w.port, protocol: w.protocol }),
  ];
  return (
    firewall(s).waiting.items.length > 0 &&
    html`<h2>연결을 기다리는 포트에서 고르기</h2>${waitingSections(s, ["포트", "프로토콜", "프로그램", ""], cells)}`
  );
}

function findResult(s, result) {
  const [look, title, text] = conclusion(result);
  return html`${notice(look, html`<strong>${title}</strong><br>${text}`)}${
    result.protocol &&
    html`<p class="sub">이 포트는 TCP와 UDP를 모두 받습니다. 아래는 더 막힌 쪽인 ${PROTOCOLS[result.protocol]}의 결과입니다.</p>`
  }
${steps(result.checks.map((check) => explain(check, result.port, result)))}
<div class="actions">${fixes(s, result)}${reread(s, result)}${button("다시 검사", "diagnose", { port: result.port, protocol: s.find.protocol })}</div>`;
}

const reread = (s, { port }) =>
  !isWindows(s) &&
  firewall(s).pf_read_at &&
  button("포트 규칙까지 다시 읽고 검사", "read-pf", { port, protocol: s.find.protocol });

function fixes(s, { port, verdict, checks }) {
  const check = (name) => checks.find((c) => c.name === name);
  const main = { look: "main" };
  if (checks.some((c) => c.reason === "block_all"))
    return !isWindows(s) && button("방화벽 화면 보기", "go", { ...main, page: "firewall" });
  switch (verdict) {
    case "blocked_by_app_firewall": {
      const path = check("app_firewall").program;
      return path && button(`${baseName(path)} 허용`, "app", { ...main, op: "allow", path });
    }
    case "blocked_by_port_rule": {
      const own = firewall(s).rules.items.some((r) => r.own && r.blocks && r.port === String(port));
      return own
        ? button(`${port}번 열기`, "port", { ...main, op: "open", port })
        : html`<span class="sub">다른 도구가 닫은 포트라 이 앱에서 풀 수 없습니다.</span>`;
    }
    case "blocked_by_rule":
      return button(`차단 규칙 ${check("block_rule").rules.length}개 끄기`, "rules", main);
    case "no_allow_rule":
      return button(`${port}번 열기`, "port", { ...main, op: "open", port });
  }
  return check("pf")?.reason === "needs_admin" && button("포트 규칙까지 검사", "read-pf", { ...main, port, protocol: s.find.protocol });
}

// G9, G10
function ports(s) {
  const { rules } = firewall(s);
  const windows = isWindows(s);
  const actions = html`${rereadPf(s)}${refresh()}${
    windows
      ? button("포트 열기", "port", { look: "main", op: "open" })
      : button("포트 번호로 닫기", "port", { op: "close" })
  }`;
  return html`${head(s, readTimes(s), actions)}${notices(s, rules)}${groupPolicy(s)}
<h2>${windows ? "포트 규칙" : "닫은 포트"}</h2>${windows ? ruleTable(rules) : closedPorts(s, rules)}
<h2>연결을 기다리는 포트</h2>${waitingTable(s, true)}`;
}

function closedPorts(s, rules) {
  if (!firewall(s).pf_read_at) return askPf(s);
  const rows = mergeProtocols(rules.items).map((r) => [
    r.port,
    PROTOCOLS[r.protocol],
    r.own ? (r.blocks ? keepWord(r.keep) : mark(["warn", "지금 열림, 재부팅하면 다시 닫힘"])) : "알 수 없음",
    r.own ? "이 앱" : titled(r.source, html`다른 도구 <small>${r.source}</small>`),
    r.own
      ? button(r.blocks ? "열기" : "계속 열기", "port", { op: "open", port: r.port, protocol: r.protocol, keep: r.keep })
      : html`<span class="sub">이 앱에서 풀 수 없음</span>`,
  ]);
  return html`${
    rules.state !== "ok" && notice("warn", "뜻을 확신하지 못한 포트 규칙이 있어 목록에서 뺐습니다.")
  }${rows.length > 0 ? table(["포트", "프로토콜", "유지", "닫은 곳", ""], rows) : html`<p>닫은 포트가 없습니다.</p>`}`;
}

const keepWord = (keep) => (keep ? "계속" : "재부팅까지");

/** TCP와 UDP로 나뉜 같은 규칙을 한 줄로 모은다. */
function mergeProtocols(rules) {
  const rows = new Map();
  for (const rule of rules) {
    const key = [rule.port, rule.source, rule.keep].join("|");
    const same = rows.get(key);
    const protocol = same && same.protocol !== rule.protocol ? "both" : rule.protocol;
    rows.set(key, { ...rule, protocol });
  }
  return [...rows.values()];
}

function ruleTable(rules) {
  const own = (r) => (r.own ? 0 : 1);
  const rows = rules.items
    .toSorted((a, b) => own(a) - own(b))
    .map((r) => [
      portText(r.port),
      PROTOCOLS[r.protocol],
      r.blocks ? mark(["bad", "차단"]) : "허용",
      keepWord(r.keep),
      r.own ? "이 앱" : titled(r.source, html`다른 곳 <small>${r.source}</small>`),
      r.own
        ? button(r.blocks ? "열기" : "닫기", "port", {
            op: r.blocks ? "open" : "close",
            port: r.port,
            protocol: r.protocol,
            keep: r.keep,
          })
        : html`<span class="sub">보기만 가능</span>`,
    ]);
  return rows.length > 0
    ? table(["포트", "프로토콜", "동작", "유지", "넣은 곳", ""], rows)
    : html`<p>포트를 정한 규칙이 없습니다.</p>`;
}

// G15, G16
function apps(s) {
  const actions = html`${refresh()}${button("앱 추가", "add-app")}`;
  return html`${head(s, appCount(s), actions)}${notices(s, firewall(s).apps)}
<p><input id="app-query" type="search" aria-label="앱 찾기" placeholder="앱 찾기" autocomplete="off" value="${s.query}"></p>
<div id="app-list">${appList(s)}</div>`;
}

/** 지금 네트워크의 모든 접속에 맞는 규칙이 아닐 때 */
const LIMITED = { conditional: "조건 있음", other_profile: "다른 프로필" };

const normal = (text) => text.normalize("NFC").toLowerCase();
const foundApps = (s) => firewall(s).apps.items.filter((app) => normal(app.name).includes(normal(s.query.trim())));

export function appCount(s) {
  const all = firewall(s).apps.items.length;
  const count = s.query.trim() ? `${all}개 중 ${foundApps(s).length}개` : `${all}개`;
  return `${count} · ${s.readAt}에 읽음`;
}

export function appList(s) {
  const { apps, waiting } = firewall(s);
  if (apps.items.length === 0)
    return apps.reason === "unknown_output"
      ? empty("앱 목록을 읽지 못했습니다.", "시스템의 답이 알던 형식과 다릅니다.", button("앱 추가", "add-app"))
      : empty("등록된 앱이 없습니다.", "허용하거나 막을 앱 파일을 직접 고르세요.", button("앱 추가", "add-app"));
  const found = foundApps(s);
  if (found.length === 0)
    return empty(
      "맞는 앱이 없습니다.",
      "글자를 지우거나 앱 파일을 직접 고르세요.",
      html`${button("글자 지우기", "clear-query")}${button("앱 추가", "add-app", { id: "add-app-empty" })}`,
    );
  const rows = found.map((app) => {
    const used = waiting.items.filter((w) => samePath(w.program, app.path)).map((w) => w.port);
    const op = app.state === "blocked" ? "allow" : "block";
    return [
      titled(app.name, html`${app.name}${isProtectedApp(s, app.path) && html` <small>보호 앱</small>`}`),
      html`${mark(appState(app.state))}${app.limited && html` <small>${LIMITED[app.limited]}</small>`}`,
      [...new Set(used)].join(", "),
      app.path
        ? button(op === "allow" ? "허용" : "차단", "app", { op, path: app.path })
        : html`<span class="sub" title="경로를 몰라 앱 파일을 직접 골라야 합니다.">「앱 추가」로 고르기</span>`,
    ];
  });
  return table(["앱", "들어오는 연결", "지금 쓰는 포트", ""], rows);
}

// G19, G20
function toggles(s) {
  const { status } = firewall(s);
  const toggle = (name, text, on, data) =>
    row(
      name,
      text,
      toggleMark(on),
      html`<button type="button" class="switch" role="switch" id="switch-${Object.values(data).join("-")}" aria-checked="${on ? "true" : "false"}" aria-label="${toggleName({ action: data.action, target: data })}" data-do="toggle" data-action="${data.action}" data-profile="${data.profile ?? ""}" data-on="${on ? "" : "on"}"${on == null && html` disabled`}></button>`,
    );
  const rows = isWindows(s)
    ? status.profiles.map((p) =>
        toggle(
          html`${PROFILES[p.profile][0]}${p.current && html` <span class="sub">· 지금 사용 중</span>`}`,
          PROFILES[p.profile][1],
          p.enabled,
          { action: "firewall_set", profile: p.profile },
        ),
      )
    : [
        toggle("앱 방화벽", "앱마다 들어오는 연결을 허용하거나 막습니다.", macEnabled(status), { action: "firewall_set" }),
        toggle("모두 차단", "허용한 앱까지 들어오는 연결을 막습니다.", status.app_firewall.block_all, { action: "block_all_set" }),
        toggle("은신 모드", "ping 같은 탐색 요청에 응답하지 않습니다.", status.app_firewall.stealth, { action: "stealth_set" }),
      ];
  return html`${head(s, readTimes(s), refresh())}${notices(s)}${groupPolicy(s)}<ul class="rows">${rows}</ul>`;
}

// G24, G25
function history(s) {
  const lines = s.view.unreadable ?? [];
  const top = html`${head(s, "이 앱이 바꾼 것만 보입니다", refresh())}${notices(s)}${
    lines.length > 0 &&
    notice(
      "warn",
      html`<strong>기록 ${lines.length}건을 읽지 못해 뺐습니다.</strong> 기록 파일(history.jsonl)의 ${lines.join(", ")}번째 줄이 깨졌거나 새 버전이 쓴 것입니다. 그 줄은 지우지 않고 그대로 둡니다.`,
    )
  }`;
  const { Ok: records, Err: error } = s.view.records;
  if (error) return html`${top}${unreadable(error)}`;
  if (records.length === 0)
    return html`${top}${empty(
      "아직 이 앱으로 바꾼 것이 없습니다.",
      "포트나 앱을 바꾸면 여기에 남고 한 건씩 되돌릴 수 있습니다.",
      html`${button("포트로 가기", "go", { page: "ports" })}${button("앱으로 가기", "go", { page: "apps" })}`,
    )}`;
  const rows = records.map((r) => [
    r.id,
    shortTime(r.time),
    r.via === "gui" ? "화면" : "명령",
    r.label,
    mark(recordState(r)),
    r.undoable && button("되돌리기", "undo", { record: r.id }),
  ]);
  return html`${top}${table(["번호", "때", "한 곳", "바꾼 것", "상태", ""], rows)}`;
}

// G28
function protect(s) {
  const actions = html`${button("포트 추가", "protect", { op: "port" })}${button("앱 추가", "protect", { op: "app" })}`;
  const rows = protectedItems(s).map((item, index) => [
    item.port ?? baseName(item.path),
    item.port ? "포트" : "앱",
    item.note,
    item.builtin ? "내장" : "직접 등록",
    !item.builtin &&
      html`${button("고치기", "protect", { op: "edit", index })} ${button("빼기", "protect", { op: "remove", index })}`,
  ]);
  return html`${head(s, "막으면 원격 접속이 끊기는 포트와 앱", actions)}${notices(s)}${
    pending(s) &&
    notice(
      "warn",
      html`<strong>보호 목록을 등록하지 않았습니다.</strong> SSH 22번과 원격 데스크톱 3389번만 보호합니다.`,
      button("등록", "setup"),
    )
  }${table(["대상", "종류", "설명", "등록", ""], rows)}
<p class="sub">AI와 다른 프로그램은 이 앱의 명령으로 목록을 볼 수만 있습니다.</p>`;
}

/** 맥에서 시스템 서비스의 포트를 대신 여는 프로그램. 포트마다 다른 서비스다. */
const LAUNCHD = "/sbin/launchd";
const SERVICES = { 445: "파일 공유", 3283: "원격 관리", 5900: "화면 공유" };

/** 첫 실행 화면에서 고를 수 있는 것. 같은 프로그램의 포트를 한 줄로 모은다. */
export function candidates(s) {
  const found = new Map();
  for (const w of firewall(s)?.waiting.items ?? []) {
    if (!w.program || w.local_only) continue;
    const service = w.program === LAUNCHD;
    // 내장 포트는 이미 보호한다.
    if (service && isProtectedPort(s, w.port)) continue;
    const key = service ? `${LAUNCHD}:${w.port}` : w.program;
    const name = service ? (SERVICES[w.port] ?? "시스템 서비스") : baseName(w.program);
    const one = found.get(key) ?? { key, name, path: service ? null : w.program, ports: new Map() };
    one.ports.set(`${w.port} ${PROTOCOLS[w.protocol]}`, w.port);
    found.set(key, one);
  }
  return [...found.values()].map(({ ports, ...one }) => ({
    ...one,
    labels: [...ports.keys()],
    ports: [...new Set(ports.values())],
  }));
}

/** 첫 실행 화면에서 고른 것. 같은 대상이면 앞의 것이 남아, 설명을 직접 적은 것을 앞에 둔다. */
export function setupItems(s) {
  const { chosen, extra } = s.setup;
  const programs = candidates(s).filter(({ key }) => chosen.includes(key));
  const items = programs.flatMap(({ name, path, ports }) => [
    ...(path ? [{ type: "app", path, note: "원격 접속 앱", builtin: false }] : []),
    ...ports.map((port) => ({ type: "port", port, note: path ? `${name}의 포트` : name, builtin: false })),
  ]);
  return [...extra, ...items];
}

// G30
function firstRun(s) {
  const { chosen, extra } = s.setup;
  const found = candidates(s);
  const rows = found.map(({ key, name, labels }) => [
    html`<label><input type="checkbox" id="pick-${key}" data-pick="${key}"${chosen.includes(key) && html` checked`}> ${titled(name, name)}</label>`,
    labels.join(", "),
  ]);
  const names = [...found.filter(({ key }) => chosen.includes(key)).map(({ name }) => name), ...extra.map((i) => (i.port ? `${i.port}번` : baseName(i.path)))];
  const label = names.length > 2 ? `${names[0]} 외 ${names.length - 1}개 등록` : `${names.join(", ")} 등록`;
  return html`<div class="app full"><main class="first">
<h1>원격 접속에 쓰는 것을 골라 주세요</h1>
<p>등록해 두면 실수로 막아 원격 접속이 끊기는 일을 줄일 수 있습니다.</p>
${notice("warn", "등록하기 전에는 SSH 22번과 원격 데스크톱 3389번만 보호합니다.")}${
    firewall(s)?.waiting.reason === "needs_admin" &&
    notice(
      "warn",
      "일부만 읽었습니다. 화면 공유처럼 시스템이 여는 것은 포트 규칙을 읽어야 보입니다. 관리자 인증을 한 번 받습니다.",
      button("포트 규칙 읽기", "read-pf"),
    )
  }
<h2>연결을 기다리는 프로그램</h2>
${rows.length > 0 ? table(["프로그램", "포트"], rows) : html`<p>바깥 연결을 기다리는 프로그램이 없습니다.</p>`}
${extra.length > 0 && html`<h2>직접 고른 것</h2>${table(
    ["대상", "설명", ""],
    extra.map((item, index) => [item.port ?? baseName(item.path), item.note, button("빼기", "setup-remove", { index })]),
  )}`}
<p>${button("포트 직접 입력", "protect", { op: "port" })} ${button("앱 직접 고르기", "protect", { op: "app" })}</p>
<p class="sub">프로그램을 고르면 그 프로그램의 포트도 함께 등록합니다. 등록할 때 관리자 인증을 한 번 받습니다.</p>
<div class="actions">${button("건너뛰기", "skip")}${button(names.length ? label : "등록", "setup-save", { look: "main", disabled: names.length === 0 })}</div>
</main></div>`;
}

export const toast = ({ text, record, look = "ok", word = "완료" }) =>
  html`<div class="toast"><p><span class="${look}">${word}</span> ${text}${record && ` 기록 ${record}번`}</p>${
    record && button("기록 보기", "go", { page: "history", id: "toast-history" })
  }</div>`;

// 대화상자

const title = (text) => html`<h2 id="dialog-title">${text}</h2>`;
const actions = (...buttons) => html`<div class="actions">${buttons}</div>`;
const close = (text = "취소") => button(text, "close");
const changes = (rows) =>
  html`<dl class="change">${rows.map(([name, value]) => html`<div><dt>${name}</dt><dd>${value}</dd></div>`)}</dl>`;
const arrow = (before, after) => html`${mark(before)} → ${mark(after)}`;

const choice = (name, label, options, value) =>
  html`<div class="field"><span>${label}</span><div class="choice" role="radiogroup" aria-label="${label}">${options.map(
    ([key, text, disabled]) =>
      html`<label><input type="radio" name="${name}" id="${name}-${key}" value="${key}"${key === value && html` checked`}${disabled && html` disabled`}>${text}</label>`,
  )}</div></div>`;

export function dialog(d, s) {
  const views = { checking, waiting, applying, failed, unread: unreadList, changed: changedElsewhere };
  const view = views[d.stage] ?? { change: confirm, protect: protectForm, feedback }[d.kind];
  return view(d, s);
}

/** 바꾸기 직전에 값을 다시 견주는 동안. 아직 인증 전이라 그만둘 수 있다. */
const checking = (d) => html`${title(d.title)}
<p><span class="now">확인하는 중</span> 지금 값이 그대로인지 다시 읽고 있습니다.</p>${actions(close())}`;

// G31, G32
function waiting(d, s) {
  const place = isWindows(s) ? "사용자 계정 컨트롤 창" : "macOS 인증 창";
  return html`${title(d.title)}${isWindows(s) && d.kind === "change" && changes(changeRows(d, s))}
<p><span class="now">기다리는 중</span> ${place}에서 승인하세요.</p>
<p class="sub">60초 안에 승인하지 않으면 아무것도 바꾸지 않고 끝냅니다. 그만두려면 그 창에서 취소하세요.</p>`;
}

// G33
const applying = (d) => html`${title(d.title)}
${progress(["관리자 인증", "적용", "다시 읽어 확인", "기록"], 2)}
${actions(button("닫기", "close", { disabled: true }))}`;

// G35, G36
function failed(d, s) {
  const { error } = d;
  const retry = button("다시 시도", "retry", { look: "main" });
  if (error.code === "auth_canceled")
    return html`${title("취소했습니다")}
<p>${{ pf: "포트 규칙을 읽지 않았습니다.", save: "보호 목록은 바뀌지 않았습니다." }[d.kind] ?? `${josa(subject(d.change), "은/는")} 바뀌지 않았습니다.`}</p>
${actions(close("닫기"), retry)}`;
  if (error.code === "auth_failed")
    return html`${title(d.kind === "pf" ? "읽지 못했습니다" : "바꾸지 못했습니다")}
${notice("bad", html`<strong>관리자 인증을 받지 못했습니다.</strong><br>${
      d.kind === "change" ? `${josa(subject(d.change), "은/는")} 바뀌지 않았습니다.` : "바뀐 것이 없습니다."
    }`)}
<p>이 계정이 관리자인지 확인하고 다시 시도하세요.</p>${actions(close("닫기"), retry)}`;
  if (error.code === "result_unknown")
    return html`${title("결과를 확인하지 못했습니다")}
${notice("warn", html`<strong>${error.message}</strong>`)}
<p>${error.next}</p>${actions(close("닫기"), d.kind === "change" && button("화면에서 보기", "show-target", { look: "main" }))}`;
  if (error.code === "protect_changed")
    return html`${title("저장하지 않았습니다")}
${notice("warn", html`<strong>${error.message}</strong>`)}
<p>${error.next}</p>${actions(close("닫기"))}`;
  if (error.code === "verify_failed" && error.details)
    return html`${title("적용을 확인하지 못했습니다")}
${notice("bad", html`<strong>다시 읽은 값이 원하는 값과 다릅니다.</strong>${
      d.change?.action === "stealth_set" &&
      html`<br>앱 방화벽이 꺼져 있으면 은신 모드가 켜지지 않을 수 있습니다.`
    }`)}
${changes([
  ["원하는 값", mark(stateWords(error.details.wanted, isWindows(s)))],
  ["지금 값", mark(stateWords(error.details.now, isWindows(s)))],
])}${actions(close("닫기"), button("화면에서 보기", "show-target", { look: "main" }))}`;
  return html`${title("하지 못했습니다")}${notice("bad", html`<strong>${error.message}</strong>`)}
${error.next && html`<p class="lines">${error.next}</p>`}${actions(close("닫기"), retry)}`;
}

// G27
function changedElsewhere(d, s) {
  const { recorded, now } = d.error.details ?? {};
  const target = d.original ?? d.change;
  return html`${title(d.change.action === "undo" ? "되돌리지 않았습니다" : "바꾸지 않았습니다")}
<p>${d.change.action === "undo" ? `기록 ${d.change.target.record}번 뒤에` : "그 사이"} 다른 곳에서 바뀌었습니다. 시스템 설정이나 다른 프로그램이 바꿨을 수 있습니다. 아무것도 바꾸지 않았습니다.</p>
${recorded &&
  changes([
    ["대상", subject(target)],
    ["이 앱이 바꾼 값", mark(stateWords(recorded, isWindows(s)))],
    ["지금 값", mark(stateWords(now, isWindows(s)))],
  ])}${actions(close("닫기"), button("화면에서 직접 바꾸기", "show-target", { look: "main" }))}`;
}

const unreadList = (d) => html`${title("읽지 못한 규칙")}
<ul class="list">${d.items.map((u) => html`<li>${u.rule || "이름을 모르는 규칙"}: ${u.field}<br><span class="sub">${u.reason}</span></li>`)}</ul>
${actions(close("닫기"))}`;

// G11~G14, G17, G18, G21~G23, G26
function confirm(d, s) {
  return html`${title(d.title)}${d.change.target.port !== undefined && portForm(d)}${
    d.choose &&
    choice("op", "들어오는 연결", [["allow", "허용"], ["block", "차단"]], d.change.action === "app_allow" ? "allow" : "block")
  }<div id="preview">${preview(d, s)}</div>`;
}

const portForm = (d) => html`<label class="field"><span>포트 번호</span>
<input id="port" type="text" inputmode="numeric" autocomplete="off" value="${d.port}"></label>
${choice("protocol", "프로토콜", [["both", "둘 다"], ["tcp", "TCP"], ["udp", "UDP"]], d.change.target.protocol)}
${choice("keep", "유지", [["temporary", "재부팅까지", d.locked], ["keep", "계속"]], d.keep ? "keep" : "temporary")}
${d.locked && html`<p class="sub">${d.port}번은 「계속」으로 닫혀 있습니다. 차단 규칙을 지우면 되살릴 수 없어 「재부팅까지」는 고를 수 없습니다.</p>`}`;

/** 다시 입력받을 글. 핵심 기능이 견주는 값과 같다. */
export const retypeText = (hit) => (hit.port ? String(hit.port) : baseName(hit.path));

export const canSubmit = (d) =>
  Boolean(d.preview) && (d.preview.hits.length === 0 || d.typed.normalize("NFC") === retypeText(d.preview.hits[0]));

/** 값을 고를 때마다 바뀌는 부분 */
export function preview(d, s) {
  if (d.change.target.port === 0) return noPort(d);
  if (d.error) return previewError(d);
  const hits = d.preview?.hits ?? [];
  const risky = hits.length > 0 || isTurningOff(d.change);
  const installs = d.preview?.installs ?? [];
  const name = actionName(d.change);
  return html`${
    d.moved && notice("warn", "그 사이 값이 바뀌어 바뀔 내용을 다시 계산했습니다. 다시 확인하세요.")
  }${d.found && notice("warn", "관리자 권한으로 다시 보니 막히는 보호 대상이 더 있어 멈췄습니다. 아무것도 바꾸지 않았습니다.")}${hits.length > 0 && danger(hits)}${isTurningOff(d.change) && turningOff(d.change, s)}
${d.change.action === "rule_disable" && ruleList(d.change.target.rules)}
${d.original && html`<p>${d.recordText}</p>`}
${changes(changeRows(d, s))}
${d.change.action === "stealth_set" && d.change.target.enabled && notice("warn", "ping으로 확인하는 도구에는 이 컴퓨터가 꺼진 것처럼 보일 수 있습니다.")}
${installs.length > 0 && notice("warn", html`<strong>부팅 작업을 하나 설치합니다.</strong><br>재부팅할 때마다 닫은 포트를 다시 닫습니다. 만들 파일은 ${installs.join(", ")}입니다.`)}
${hits.length > 0 && html`<label class="retype">그래도 하려면 ${josa(retypeText(hits[0]), "을/를")} 다시 입력하세요.<input id="typed" type="text" autocomplete="off" value="${d.typed}"></label><p class="bad" id="typed-problem" hidden>입력한 값이 다릅니다.</p>`}
<p class="sub">다음 단계에서 관리자 인증을 받습니다.</p>
${actions(
  d.change.action === "firewall_set" && !d.change.target.enabled && button("원인 찾기로 가기", "go", { page: "find", id: "dialog-find" }),
  close(),
  button(installs.length > 0 ? `설치하고 ${name}` : name, "submit", { look: risky ? "danger" : "main", disabled: !canSubmit(d) }),
)}`;
}

const noPort = (d) => html`<p${d.problem ? html` class="bad" role="alert"` : html` class="sub"`}>${d.problem ?? "포트 번호를 넣으세요."}</p>
${actions(close(), button(d.change.action === "port_open" ? "열기" : "닫기", "submit", { look: "main", disabled: true }))}`;

function previewError({ error }) {
  const rules = error.code === "blocked_by_other_rule" && error.details;
  return html`${notice(
    "bad",
    rules
      ? html`<strong>다른 프로그램의 차단 규칙 ${rules.length}개가 막고 있습니다.</strong><br>허용 규칙을 더해도 열리지 않아 차단 규칙을 먼저 꺼야 합니다.`
      : html`<strong>${error.message}</strong>${!rules && error.next && html`<br>${error.next}`}`,
  )}${actions(close(), rules && button(`차단 규칙 ${rules.length}개 끄기`, "blocking-rules", { look: "main" }))}`;
}

const isTurningOff = ({ action, target }) => action === "firewall_set" && !target.enabled;

function turningOff(change, s) {
  const inUse = !isWindows(s) || firewall(s)?.status.profiles.some((p) => p.current && p.profile === change.target.profile);
  return notice(
    "warn",
    html`<strong>${inUse ? "지금 네트워크에서" : "그 네트워크에서"} 들어오는 연결을 막지 않게 됩니다.</strong><br>${
      isWindows(s) && "Microsoft는 방화벽을 끄지 않기를 권합니다. "
    }한 프로그램만 막혔다면 원인 찾기를 먼저 써 보세요.`,
  );
}

function danger(hits) {
  const names = hits.map((h) => `${h.port ? `${h.port}번` : baseName(h.path)}${h.note && ` (${h.note})`}`).join(", ");
  const unsure = hits.some((h) => h.unsure);
  return notice(
    "bad",
    html`<strong>위험: 보호 대상 ${hits.length}개가 막힐 수 있습니다.</strong><br>${names}. 원격으로 이 컴퓨터에 다시 들어오지 못할 수 있고, 지금 원격으로 접속해 있다면 그 연결도 끊길 수 있습니다.${
      unsure && " 어떤 프로그램이 쓰는 포트인지 다 볼 수 없어 막힐 수 있는 것으로 다룹니다."
    }`,
  );
}

const ruleList = (rules) =>
  table(
    ["규칙", "프로토콜", "프로그램"],
    rules.map((r) => [r.name, { 6: "TCP", 17: "UDP", 256: "모두" }[r.protocol] ?? r.protocol, r.program ? baseName(r.program) : "모든 프로그램"]),
  );

/** 확인 창의 「바뀔 내용」 */
export function changeRows(d, s) {
  const { action, target } = d.change;
  const windows = isWindows(s);
  const { before, after } = d.preview ?? {};
  if (action === "undo") {
    if (!d.preview) return [["되돌릴 값", "확인하는 중"]];
    return [
      [subject(d.original), before ? arrow(stateWords(before, windows), stateWords(after, windows)) : mark(stateWords(after, windows))],
      ["지금 상태", before ? "기록과 같음" : "인증받은 뒤 기록과 견줌"],
    ];
  }
  if (target.port !== undefined) return portRows(d, s);
  if (target.path !== undefined)
    return [["들어오는 연결", arrow(appNow(d, s), action === "app_allow" ? ["ok", "허용"] : ["bad", "차단"])], ["앱", target.path]];
  if (action === "rule_disable") return [["규칙 상태", "켜짐 → 꺼짐"]];
  const rows = [[toggleName(d.change), before ? arrow(["", onOff(switchValue(d.change, before))], ["", onOff(target.enabled)]) : onOff(target.enabled)]];
  if (action === "block_all_set")
    rows.push(["허용한 앱의 접속", target.enabled ? arrow(["", "받음"], ["bad", "막힘"]) : arrow(["", "막힘"], ["ok", "받음"])]);
  if (action === "stealth_set")
    rows.push(
      ["ping 같은 탐색 요청", target.enabled ? "응답함 → 응답하지 않음" : "응답하지 않음 → 응답함"],
      ["허용된 앱의 접속", "그대로 받음"],
    );
  return rows;
}

/** 윈도우의 `before`는 이 앱이 넣은 규칙만이라, 다른 규칙까지 본 앱 목록에서 찾는다. */
function appNow({ change, preview }, s) {
  if (!isWindows(s)) return stateWords(preview?.before, false);
  const app = firewall(s)?.apps.items.find((a) => samePath(a.path, change.target.path));
  return appState(app?.state ?? "unlisted");
}

function portRows(d, s) {
  const { action, target } = d.change;
  const windows = isWindows(s);
  const { waiting, status } = firewall(s);
  const here = waiting.items.filter(
    (w) => w.port === target.port && (target.protocol === "both" || w.protocol === target.protocol),
  );
  const open = action === "port_open";
  const rows = [
    ["바깥 접속", arrow(portNow(target, here, s), open ? ["ok", "열림"] : ["bad", "막힘"])],
  ];
  if (!open) rows.push(["이 컴퓨터 안", "그대로 열림 (localhost)"]);
  if (windows && open)
    rows.push(["프로필", status.profiles.filter((p) => p.current).map((p) => PROFILES[p.profile][0]).join(", ") + " (지금 사용 중)"]);
  rows.push(
    ["쓰는 프로그램", [...new Set(here.map(programName))].join(", ") || (waiting.state === "ok" ? "없음" : "확인 안 함")],
    ["유지", keepWord(d.keep)],
  );
  return rows;
}

/** 닫거나 열기 전의 값. 근거가 없으면 열렸다고 하지 않는다. */
function portNow(target, here, s) {
  const { rules, pf_read_at } = firewall(s);
  const matching = rules.items.filter((r) => r.port === String(target.port) && (target.protocol === "both" || [target.protocol, "both"].includes(r.protocol)));
  if (matching.some((r) => r.blocks)) return ["bad", "막힘"];
  if (isWindows(s)) return here.length > 0 ? reach(here[0].diagnosis) : ["sub", "확인 안 함"];
  return pf_read_at && rules.state === "ok" ? ["ok", "열림"] : ["sub", "확인 안 함"];
}

// G29
function protectForm(d) {
  const item = d.item;
  const isPort = "port" in item;
  if (d.op === "remove")
    return html`${title(d.title)}
${notice("warn", "빼면 이 대상을 막을 때 다시 입력을 받지 않고, 명령도 거절하지 않습니다.")}
${protectActions(d, "빼기")}`;
  return html`${title(d.title)}${
    isPort
      ? html`<label class="field"><span>포트 번호</span><input id="protect-port" type="text" inputmode="numeric" autocomplete="off" value="${item.port}"></label>`
      : html`<div class="field"><span>앱</span><span>${baseName(item.path)} ${button("다른 앱 고르기", "protect-pick")}</span></div>`
  }<label class="field"><span>설명</span><input id="protect-note" type="text" autocomplete="off" value="${item.note}"></label>
${d.problem && html`<p class="bad" role="alert">${d.problem}</p>`}${protectActions(d, d.op === "edit" ? "고치기" : "추가")}`;
}

const protectActions = (d, text) => html`${
  !d.setup && html`<p class="sub">보호 목록은 관리자만 바꿀 수 있어 매번 인증을 받습니다.</p>`
}${actions(close(), button(text, "protect-save", { look: "main" }))}`;

// 불편한 점 보내기. 시안에 없던 화면이고 문구는 Hossam 앱의 공통 규격을 따른다.

const link = (text, page) => button(text, "feedback-page", { look: "link", page });
const ACCOUNTS = {
  yes: "GitHub 로그인됨",
  no: "GitHub 로그인 안 됨 (전송할 때 로그인)",
  until_exit: "GitHub 로그인됨 (앱을 끄면 로그아웃)",
};

export const canSend = (d) => d.step === "write" && d.title.trim() !== "";

/** `step`은 write, checking, login, posting, again(결과를 모르는 글을 다시 보낼지 고르기) */
function feedback(d) {
  if (d.step === "again") return sendAgain;
  const busy = d.step !== "write";
  const locked = busy && html` readonly`;
  return html`${title("불편한 점 보내기")}
${notice("", "이 앱의 GitHub 저장소에 공개 이슈로 등록됩니다. 제목과 내용, 보낸 GitHub 계정은 누구나 볼 수 있으니 비밀번호나 개인 정보는 적지 마세요.")}
<label class="stack">제목<input id="feedback-title" type="text" maxlength="256" autocomplete="off" placeholder="한 줄로 줄인 제목" value="${d.title}"${locked}></label>
<label class="stack">내용<textarea id="feedback-body" rows="7" placeholder="무엇을 하다가 어떤 점이 불편했는지 적어 주세요."${locked}>
${d.body}</textarea></label>
<p class="sub">함께 보내는 정보(이것뿐입니다): ${d.about}</p>
${d.step === "login" && loginCode(d)}
<p class="lines" id="feedback-status" role="status">${feedbackStatus(d.status)}</p>
<p class="sub">${ACCOUNTS[d.account]}${["yes", "until_exit"].includes(d.account) && html` ${button("로그아웃", "feedback-sign-out", { disabled: busy })}`}</p>
${actions(
  button(busy ? "취소" : "닫기", busy ? "feedback-cancel" : "close", { id: "feedback-close", disabled: d.step === "posting" }),
  button("전송", "feedback-send", { look: "main", id: "feedback-send", disabled: !canSend(d) }),
)}`;
}

const loginCode = (d) => html`<div class="notice"><p>GitHub 로그인이 필요합니다. 브라우저에서 열린 페이지에 이 코드를 입력하고 허용하면 이어서 보냅니다.</p>
<div class="code"><strong id="feedback-code">${d.code}</strong>${button("코드 복사", "feedback-copy")}${button("브라우저 다시 열기", "feedback-page", { page: "login" })}</div></div>`;

function feedbackStatus({ text, number, maybe, revoke } = {}) {
  if (number) return html`보냈습니다. ${link(`이슈 #${number} 보기`, "issue")}`;
  if (maybe)
    return html`${text} 이미 등록됐을 수 있습니다. 다시 보내면 같은 이슈가 두 개 생길 수 있으니 먼저 ${link("이슈 목록", "issues")}을 확인하세요.`;
  if (revoke) return html`${text} 앱에 준 허용까지 거두려면 ${link("GitHub 설정", "revoke")}에서 해제하세요.`;
  return text;
}

const sendAgain = html`${title("앞서 보낸 글이 이미 등록됐을 수 있습니다")}
<p>다시 보내면 같은 이슈가 두 개 생길 수 있습니다. 이슈 목록에서 먼저 확인하세요.</p>
<div class="actions wrap">${button("취소", "feedback-back")}${button("등록됐으니 글 지우기", "feedback-clear")}${button("다시 보내기", "feedback-again")}${button("이슈 목록 보기", "feedback-page", { look: "main", page: "issues" })}</div>`;
