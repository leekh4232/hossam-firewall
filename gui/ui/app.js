// 화면의 상태를 들고 핵심 기능을 부른다. 모양은 views.js, 말은 words.js에 있다.

import * as views from "./views.js";
import { actionName, baseName, differences, doneText, samePath, shortTime, toggleName } from "./words.js";

const { invoke, Channel } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);

const SKIPPED = "protect-setup-skipped";
/** 이보다 빨리 끝나면 「읽는 중」을 보이지 않아 화면이 깜빡이지 않는다. */
const SLOW_MS = 300;
const TOAST_MS = 5000;

const s = {
  platform: navigator.userAgent.includes("Windows") ? "windows" : "macos",
  page: "status",
  view: null,
  readAt: null,
  reading: null,
  changed: [],
  /** 다른 변경 때문에 하지 못한 대화상자 */
  busy: null,
  find: { port: "", result: null },
  query: "",
  /** 접어 둔 섹션. 세 화면이 함께 쓴다. */
  folded: [],
  skipped: localStorage.getItem(SKIPPED) === "yes",
  setup: { open: false, chosen: [], extra: [] },
};

let dialog = null;
/** 한글을 조합하는 중에 입력 칸을 바꾸면 글자가 깨진다. */
let composing = false;
/** 누르고 있는 단추를 다시 만들면 손을 뗄 때 클릭이 생기지 않는다. */
let pressed = false;
/** 조합하거나 누르는 동안 미룬 그리기가 있는지 */
let delayed = false;

// 그리기

/** 지금 그리면 안 되면 미뤄 두고 `true`를 낸다. */
function hold() {
  const held = composing || pressed;
  if (held) delayed = true;
  return held;
}

function resume() {
  if (!delayed || composing || pressed) return;
  delayed = false;
  render();
  renderDialog();
}

function draw(element, content) {
  const active = element.contains(document.activeElement) ? document.activeElement : null;
  const { id, selectionStart, selectionEnd } = active ?? {};
  element.innerHTML = content;
  const same = id && $(id);
  if (!same) return;
  same.focus();
  if (["text", "search", "textarea"].includes(same.type)) same.setSelectionRange(selectionStart, selectionEnd);
}

function render() {
  if (hold()) return;
  const scroll = document.querySelector(".pane, .first")?.scrollTop;
  // 왼쪽 메뉴는 다시 만들지 않는다. 화면 읽기와 자동화 도구가 붙잡은 단추가 사라지면 다음 누름이 듣지 않는다.
  if (views.needsSetup(s) || !$("pane")) draw($("root"), views.root(s));
  else {
    draw($("pane"), views.pane(s));
    markSide();
  }
  const pane = document.querySelector(".pane, .first");
  if (scroll && pane) pane.scrollTop = scroll;
}

function markSide() {
  for (const item of document.querySelectorAll(".side button")) {
    if (item.dataset.page === s.page) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  }
  $("side-pending").hidden = !views.pending(s);
}

function renderDialog() {
  const element = $("dialog");
  if (!dialog) {
    element.close();
    element.innerHTML = "";
    return;
  }
  if (hold()) return;
  draw(element, views.dialog(dialog, s));
  if (!element.open) element.showModal();
}

/** 입력 칸은 그대로 두고 바뀔 내용만 다시 그린다. */
function renderPreview() {
  const element = $("preview");
  if (element && !hold()) draw(element, views.preview(dialog, s));
}

let toastTimer;
function toast(content) {
  clearTimeout(toastTimer);
  $("toast").innerHTML = views.toast(content);
  toastTimer = setTimeout(hideToast, TOAST_MS);
}
const hideToast = () => ($("toast").innerHTML = "");

const clock = () => new Date().toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });

// 읽기

let readNumber = 0;

/** `own`이면 이 앱이 바꾼 직후라 달라진 값을 알리지 않는다. */
async function read({ own = false } = {}) {
  const number = ++readNumber;
  const current = () => number === readNumber;
  const reading = { step: 0, slow: !s.view };
  s.reading = reading;
  render();
  const timer = setTimeout(() => {
    reading.slow = true;
    if (current()) render();
  }, SLOW_MS);
  const step = new Channel();
  step.onmessage = () => {
    reading.step += 1;
    if (current() && !s.view) render();
  };
  let view;
  try {
    view = await invoke("read", { step });
  } catch (error) {
    view = failedView(error);
  } finally {
    clearTimeout(timer);
  }
  // 멈췄거나 더 새로 읽기 시작했으면 버린다.
  if (!current()) return;
  const [before, after] = [s.view?.firewall.Ok, view.firewall.Ok];
  if (own) s.changed = [];
  else if (before && after) s.changed = [...differences(before, after), ...s.changed];
  Object.assign(s, { view, reading: null, readAt: clock() });
  render();
}

function failedView(error) {
  const failure = { Err: { code: "read_failed", message: "값을 읽지 못했습니다.", next: String(error) } };
  return { platform: s.platform, firewall: failure, protect: failure, records: failure };
}

function stopReading() {
  readNumber += 1;
  s.reading = null;
  render();
}

// 원인 찾기

const parsePort = (text) => {
  const port = /^\d{1,5}$/.test(text.trim()) ? Number(text) : 0;
  return port >= 1 && port <= 65535 ? port : null;
};
const BAD_PORT = "1부터 65535 사이의 번호를 입력하세요.";

/** `protocol`은 표에서 고른 줄의 것. 번호를 직접 넣었으면 없음 */
async function diagnose(text, protocol) {
  const port = parsePort(text);
  s.page = "find";
  s.find = { port: text, protocol, result: null, busy: port !== null, error: port === null && BAD_PORT };
  render();
  if (port === null) return;
  const find = s.find;
  try {
    find.result = await invoke("diagnose", { port, protocol: protocol ?? null });
    find.at = clock();
  } catch (error) {
    find.error = error.message ?? String(error);
  }
  find.busy = false;
  if (s.find === find) render();
}

// 확인 대화상자

const isConfirming = () => dialog?.kind === "change" && dialog.stage === "confirm";
const isWaiting = () => ["waiting", "applying"].includes(dialog?.stage);

function openChange(change, options = {}) {
  dialog = { kind: "change", stage: "confirm", change, keep: false, typed: "", found: null, ...options };
  dialog.title ??= actionName(change);
  if (change.target.port !== undefined) syncPort();
  hideToast();
  renderDialog();
  refreshPreview();
}

function openPort({ op, port = "", protocol = "both", keep }) {
  openChange(
    { action: `port_${op}`, target: { port: parsePort(port) ?? 0, protocol } },
    { port, keep: keep === "true", title: op === "open" ? "포트 열기" : "포트 닫기" },
  );
}

/** 윈도우에서 「계속」으로 닫은 포트는 차단 규칙을 되살릴 수 없어 「계속」으로만 연다(G14). */
function syncPort() {
  const { change, port } = dialog;
  const { target } = change;
  target.port = parsePort(port) ?? 0;
  const keptBlock = (rule) =>
    rule.own &&
    rule.blocks &&
    rule.keep &&
    rule.port === String(target.port) &&
    (target.protocol === "both" || rule.protocol === target.protocol);
  dialog.locked =
    s.view.platform === "windows" && change.action === "port_open" && s.view.firewall.Ok.rules.items.some(keptBlock);
  if (dialog.locked) dialog.keep = true;
}

/** 핵심 기능에 바뀔 내용을 묻는다. 그 사이 대화상자가 바뀌었으면 버리고 `false`를 낸다. */
async function refreshPreview() {
  const target = dialog;
  const number = (target.number = (target.number ?? 0) + 1);
  const current = () => dialog === target && target.number === number && ["confirm", "checking"].includes(target.stage);
  const { change, keep } = target;
  Object.assign(target, { error: null, problem: null });
  if (change.target.port === 0) {
    target.preview = null;
    if (target.port) target.problem = BAD_PORT;
    renderPreview();
    return false;
  }
  try {
    const preview = await invoke("preview", { change, keep, found: target.found ?? [] });
    if (!current()) return false;
    const moved = target.preview && facts(target.preview) !== facts(preview) && target.asked === question(target);
    if (moved) Object.assign(target, { moved: true, typed: "" });
    if (target.asked !== question(target)) target.moved = false;
    target.preview = preview;
    target.asked = question(target);
    renderPreview();
    return !moved;
  } catch (error) {
    if (!current()) return false;
    Object.assign(target, { error, preview: null });
    if (error.code === "changed_elsewhere") {
      target.stage = "changed";
      renderDialog();
    } else renderPreview();
    return false;
  }
}

const facts = ({ before, hits }) => JSON.stringify([before, hits]);
const question = ({ change, keep }) => JSON.stringify([change, keep]);

async function submit() {
  const target = dialog;
  // 누르는 동안 값이 바뀌었으면 아직 보이지 않은 내용이므로 먼저 보인다.
  if (delayed && target.moved) return resume();
  if (!views.canSubmit(target)) return;
  // 이 단계에서는 창으로 돌아온 때의 다시 계산이 끼어들지 않는다.
  target.stage = "checking";
  renderDialog();
  const same = await refreshPreview();
  if (dialog !== target) return;
  if (!same) {
    // 확인하는 사이 값이 바뀌었으면 새 내용을 보이고 다시 확인받는다.
    if (target.stage === "checking") target.stage = "confirm";
    renderDialog();
    return;
  }
  const { change, keep, typed } = target;
  const found = target.found ?? [];
  target.stage = "waiting";
  renderDialog();
  const confirming = new Channel();
  confirming.onmessage = () => {
    target.stage = "applying";
    renderDialog();
  };
  try {
    const done = await invoke("apply", { change, keep, typed: typed.normalize("NFC") || null, found, confirming });
    finish(target);
    toast(doneMessage(change, done));
    s.busy = null;
    if (s.page === "find") diagnose(s.find.port, s.find.protocol);
    else s.find.result = null;
  } catch (error) {
    if (error.code === "busy") {
      s.busy = target;
      target.stage = "confirm";
      finish(target);
    } else if (error.code === "protected_found") {
      // 권한이 없어 못 보던 보호 대상이다. 함께 보이고 다시 입력받는다.
      Object.assign(target, { found: [...found, ...error.details], stage: "confirm", typed: "", preview: null });
      renderDialog();
      refreshPreview();
      return;
    } else {
      target.error = error;
      target.stage = error.code === "changed_elsewhere" ? "changed" : "failed";
      renderDialog();
    }
  }
  await read({ own: true });
}

/** 끝난 일이 자기 창만 닫게 한다. */
function finish(target) {
  if (dialog === target) dialog = null;
  renderDialog();
}

function doneMessage(change, { changed, record, warnings }) {
  if (!changed) return { look: "sub", word: "그대로", text: "이미 원하는 상태라 바꾸지 않았습니다." };
  if (warnings.includes("still_blocked_by_other_rule"))
    return { look: "warn", word: "주의", text: "이 앱의 규칙은 지웠지만 다른 도구의 규칙이 아직 막고 있습니다.", record };
  return { text: doneText(change), record };
}

/** 관리자 인증을 받는 그 밖의 일. 끝나면 `after`를 부른다. */
async function withAuth(kind, title, work, after) {
  const target = { kind, title, stage: "waiting", again: () => withAuth(kind, title, work, after) };
  dialog = target;
  renderDialog();
  try {
    await work();
  } catch (error) {
    Object.assign(target, { stage: "failed", error });
    renderDialog();
    if (error.code === "protect_changed") await read({ own: true });
    return;
  }
  finish(target);
  await after();
}

const readPf = (port, protocol) =>
  withAuth("pf", "포트 규칙 읽기", () => invoke("read_pf"), async () => {
    await read({ own: true });
    if (port) await diagnose(port, protocol);
  });

// 보호 목록

const saveProtected = (items, title, after = () => {}) =>
  withAuth("save", title, () => invoke("save_protected", { items, seen: protectedItems() }), async () => {
    toast({ text: "보호 목록을 저장했습니다." });
    after();
    await read({ own: true });
  });

const protectedItems = () => s.view.protect.Ok.protected;

async function openProtect({ op, index }) {
  const setup = views.needsSetup(s);
  if (index !== undefined) {
    const item = { ...protectedItems()[index] };
    const title = op === "edit" ? "보호 대상 고치기" : `보호 목록에서 ${item.port ?? baseName(item.path)} 빼기`;
    dialog = { kind: "protect", op, index, item, title };
  } else if (op === "port") {
    dialog = { kind: "protect", op, setup, item: { type: "port", port: "", note: "", builtin: false }, title: "보호할 포트 추가" };
  } else {
    const path = await pickApp();
    if (!path) return;
    dialog = { kind: "protect", op, setup, item: { type: "app", path, note: "", builtin: false }, title: "보호할 앱 추가" };
  }
  renderDialog();
}

function submitProtect() {
  const { op, index, item, setup, title } = dialog;
  if (item.type === "port" && op !== "remove") {
    const port = parsePort(String(item.port));
    if (port === null) {
      dialog.problem = BAD_PORT;
      renderDialog();
      return;
    }
    item.port = port;
  }
  if (op !== "remove") {
    const others = setup ? [...protectedItems(), ...s.setup.extra] : protectedItems().filter((_, i) => i !== Number(index));
    const same = (other) => (item.type === "port" ? other.port === item.port : samePath(other.path, item.path));
    if (others.some(same)) {
      dialog.problem = "이미 보호하는 대상입니다.";
      renderDialog();
      return;
    }
  }
  if (setup) {
    s.setup.extra.push(item);
    dialog = null;
    renderDialog();
    render();
    return;
  }
  const items = [...protectedItems()];
  if (op === "remove") items.splice(index, 1);
  else if (op === "edit") items[index] = item;
  else items.push(item);
  saveProtected(items, title);
}

function saveSetup() {
  saveProtected(views.setupItems(s), "보호 목록 등록", () => {
    s.setup = { open: false, chosen: [], extra: [] };
  });
}

async function pickApp() {
  try {
    return await invoke("pick_app");
  } catch (error) {
    toast({ look: "bad", word: "실패", text: error.message });
    return null;
  }
}

// 불편한 점 보내기. 로그인과 전송은 Rust 쪽에서 하고 여기에는 로그인 코드와 결과만 온다.

const feedback = (command, values) => invoke(`feedback_${command}`, values);

/** `target`이 아직 열려 있으면 값을 바꾸고 다시 그린다. */
function updateFeedback(target, values) {
  Object.assign(target, values);
  if (dialog === target) renderDialog();
}

async function openFeedback() {
  const opened = await feedback("open");
  if (dialog) return;
  if (!opened) {
    toast({ look: "warn", word: "주의", text: "다른 Hossam Firewall 창에서 보내기 창이 열려 있습니다." });
    return;
  }
  const { draft, about } = opened;
  const status = draft.uncertain ? { text: "지난번에 보낸 글의 결과를 받지 못했습니다.", maybe: true } : undefined;
  dialog = { kind: "feedback", step: "write", ...draft, about, status };
  hideToast();
  renderDialog();
  showAccount(dialog);
}

const showAccount = async (target) => updateFeedback(target, { account: await feedback("account") });

function writeFeedback(values) {
  Object.assign(dialog, values);
  const { title, body } = dialog;
  feedback("write", { title, body });
  $("feedback-send").disabled = !views.canSend(dialog);
}

/** 두 번 눌러도 한 번만 보낸다. */
function askSend() {
  if (dialog.step !== "write") return;
  if (dialog.uncertain) updateFeedback(dialog, { step: "again" });
  else sendFeedback();
}

async function sendFeedback() {
  const target = dialog;
  if (target.step === "checking") return;
  target.step = "checking";
  // 취소한 뒤에 늦게 온 알림은 버린다.
  const attempt = (target.attempt = {});
  const current = () => target.attempt === attempt;
  const { title, body } = target;
  // 취소가 듣도록 준비를 마친 뒤에 취소 단추를 보인다.
  await feedback("start", { title, body });
  updateFeedback(target, { status: { text: "GitHub 로그인을 확인하는 중…" } });
  const progress = new Channel();
  progress.onmessage = (code) => {
    if (!current()) return;
    if (code) updateFeedback(target, { step: "login", code, status: { text: "브라우저에서 로그인을 마치기를 기다리는 중…" } });
    else updateFeedback(target, { step: "posting", status: { text: "GitHub에 보내는 중…" } });
  };
  let result;
  try {
    const number = await feedback("send", { progress });
    result = { title: "", body: "", uncertain: false, status: { number } };
  } catch ({ unknown, message }) {
    result = unknown
      ? { uncertain: true, status: { text: message, maybe: true } }
      : { status: { text: `${message}\n쓴 글은 그대로 있습니다.` } };
  }
  if (!current()) return;
  updateFeedback(target, { step: "write", ...result });
  showAccount(target);
}

async function cancelFeedback() {
  const target = dialog;
  if (!(await feedback("cancel"))) return;
  target.attempt = null;
  updateFeedback(target, { step: "write", status: { text: "취소했습니다. 쓴 글은 그대로 있습니다." } });
  showAccount(target);
}

async function closeFeedback() {
  const target = dialog;
  if (!(await feedback("close"))) {
    updateFeedback(target, { status: { text: "이미 GitHub에 보내는 중입니다. 결과를 받은 뒤에 닫을 수 있습니다." } });
    return;
  }
  target.attempt = null;
  if (dialog !== target) return;
  dialog = null;
  renderDialog();
}

async function signOutFeedback() {
  const target = dialog;
  const text = (await feedback("sign_out"))
    ? "이 컴퓨터의 로그인 정보를 지웠습니다."
    : "이 컴퓨터의 자격 증명 저장소에서 로그인 정보를 지우지 못했습니다.";
  updateFeedback(target, { status: { text, revoke: true } });
  showAccount(target);
}

// 단추

function go(page) {
  if (isWaiting()) return;
  dialog = null;
  renderDialog();
  hideToast();
  s.page = page;
  render();
  const pane = document.querySelector(".pane");
  if (pane) pane.scrollTop = 0;
}

const TARGET_PAGES = { port: "ports", app: "apps", rule: "find" };

const handlers = {
  go: ({ page }) => go(page),
  refresh: () => read(),
  fold: ({ section }) => {
    const { folded } = s;
    s.folded = folded.includes(section) ? folded.filter((key) => key !== section) : [...folded, section];
    render();
  },
  stop: stopReading,
  seen: () => {
    s.changed = [];
    render();
  },
  unread: ({ section }) => {
    const { rules, apps } = s.view.firewall.Ok;
    dialog = { stage: "unread", items: (section === "apps" ? apps : rules).not_checked };
    renderDialog();
  },
  again: () => {
    dialog = s.busy;
    s.busy = null;
    render();
    renderDialog();
    refreshPreview();
  },
  "read-pf": ({ port, protocol }) => readPf(port, protocol),
  diagnose: ({ port, protocol }) => diagnose(port, protocol),
  port: openPort,
  app: ({ op, path }) => openChange({ action: `app_${op}`, target: { path } }, { keep: true }),
  "add-app": async () => {
    const path = await pickApp();
    if (path) openChange({ action: "app_allow", target: { path } }, { keep: true, choose: true, title: "앱 추가" });
  },
  rules: () => openRules(s.find.result.checks.find((c) => c.name === "block_rule").rules),
  "blocking-rules": () => openRules(dialog.error.details),
  toggle: ({ action, profile, on }) => {
    const target = { enabled: on === "on", ...(profile && { profile }) };
    const change = { action, target };
    openChange(change, { keep: true, title: `${toggleName(change)} ${target.enabled ? "켜기" : "끄기"}` });
  },
  undo: ({ record }) => {
    const found = s.view.records.Ok.find((r) => r.id === Number(record));
    openChange(
      { action: "undo", target: { record: found.id } },
      {
        original: { action: found.action, target: found.target },
        recordText: `${found.label} · ${shortTime(found.time)}`,
      },
    );
  },
  "clear-query": () => {
    s.query = "";
    render();
    $("app-query").focus();
  },
  protect: openProtect,
  "protect-pick": async () => {
    const target = dialog;
    const path = await pickApp();
    if (path && dialog === target) {
      target.item.path = path;
      renderDialog();
    }
  },
  "protect-save": submitProtect,
  setup: () => {
    s.setup.open = true;
    render();
  },
  "setup-remove": ({ index }) => {
    s.setup.extra.splice(index, 1);
    render();
  },
  "setup-save": saveSetup,
  skip: () => {
    localStorage.setItem(SKIPPED, "yes");
    Object.assign(s, { skipped: true, setup: { open: false, chosen: [], extra: [] } });
    render();
  },
  feedback: openFeedback,
  "feedback-send": askSend,
  "feedback-again": sendFeedback,
  "feedback-back": () => updateFeedback(dialog, { step: "write" }),
  "feedback-clear": () => {
    feedback("clear");
    updateFeedback(dialog, { step: "write", title: "", body: "", uncertain: false, status: undefined });
  },
  "feedback-cancel": cancelFeedback,
  "feedback-sign-out": signOutFeedback,
  "feedback-page": ({ page }) => feedback("page", { page }),
  "feedback-copy": () => {
    getSelection().selectAllChildren($("feedback-code"));
    if (document.execCommand("copy"))
      updateFeedback(dialog, { status: { text: "코드를 복사했습니다. 브라우저에서 로그인을 마치기를 기다리는 중…" } });
  },
  submit,
  close: () => {
    if (dialog?.kind === "feedback") return closeFeedback();
    dialog = null;
    renderDialog();
  },
  retry: () => {
    if (dialog.again) return dialog.again();
    Object.assign(dialog, { stage: "confirm", typed: "", found: null, error: null, preview: null });
    renderDialog();
    refreshPreview();
  },
  "show-target": () => {
    const { action } = dialog.original ?? dialog.change;
    go(TARGET_PAGES[action.split("_")[0]] ?? "firewall");
  },
};

const openRules = (rules) => openChange({ action: "rule_disable", target: { rules } }, { keep: true });

document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-do]");
  if (button) handlers[button.dataset.do](button.dataset);
});

document.addEventListener("submit", (event) => {
  event.preventDefault();
  if (event.target.dataset.form === "find") diagnose($("find-port").value);
});

let previewTimer;
const inputs = {
  "find-port": (value) => (s.find.port = value),
  "app-query": (value) => {
    s.query = value;
    if (composing) return;
    $("app-list").innerHTML = views.appList(s);
    document.querySelector(".head p").textContent = views.appCount(s);
  },
  port: (value) => {
    const wasLocked = dialog.locked;
    dialog.port = value;
    Object.assign(dialog, { preview: null, typed: "", found: null });
    syncPort();
    if (dialog.locked !== wasLocked) renderDialog();
    else renderPreview();
    clearTimeout(previewTimer);
    previewTimer = setTimeout(() => isConfirming() && refreshPreview(), 250);
  },
  typed: (value) => {
    dialog.typed = value;
    const right = views.canSubmit(dialog);
    $("do-submit-").disabled = !right;
    $("typed-problem").hidden = right || !value;
    $("typed").setAttribute("aria-invalid", String(!right && value !== ""));
  },
  "protect-port": (value) => (dialog.item.port = value),
  "protect-note": (value) => (dialog.item.note = value),
  "feedback-title": (title) => writeFeedback({ title }),
  "feedback-body": (body) => writeFeedback({ body }),
};

document.addEventListener("input", ({ target }) => inputs[target.id]?.(target.value));
document.addEventListener("compositionstart", () => (composing = true));
document.addEventListener("compositionend", ({ target }) => {
  composing = false;
  inputs[target.id]?.(target.value);
  resume();
});

const release = () => {
  pressed = false;
  resume();
};
document.addEventListener(
  "pointerdown",
  ({ button, target }) => (pressed = button === 0 && target.closest("button, label") !== null),
  true,
);
// 클릭은 손을 뗀 바로 뒤에 오므로 그다음에 그린다.
document.addEventListener("pointerup", () => setTimeout(release), true);
document.addEventListener("click", () => (pressed = false), true);
document.addEventListener("pointercancel", release);
document.addEventListener("contextmenu", release);
window.addEventListener("blur", release);

document.addEventListener("change", ({ target }) => {
  if (target.dataset.pick !== undefined) {
    const { chosen } = s.setup;
    const { pick } = target.dataset;
    s.setup.chosen = target.checked ? [...chosen, pick] : chosen.filter((path) => path !== pick);
    render();
    return;
  }
  if (target.type !== "radio" || !isConfirming()) return;
  if (target.name === "op") dialog.change = { ...dialog.change, action: `app_${target.value}` };
  if (target.name === "keep") dialog.keep = target.value === "keep";
  if (target.name === "protocol") dialog.change.target.protocol = target.value;
  Object.assign(dialog, { preview: null, typed: "", found: null });
  if (dialog.change.target.port !== undefined) syncPort();
  renderDialog();
  refreshPreview();
});

$("dialog").addEventListener("keydown", (event) => {
  if (event.key !== "Enter" || event.isComposing || !event.target.matches("input[type=text]")) return;
  event.preventDefault();
  $("dialog").querySelector("[data-do=submit]:enabled, [data-do=protect-save]")?.click();
});
$("dialog").addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!isWaiting()) handlers.close();
});

// Esc를 거듭 누르면 브라우저 엔진이 `cancel`을 막아도 닫는다. 닫을 때가 아니면 다시 연다.
$("dialog").addEventListener("close", () => {
  if (dialog && !$("dialog").open) renderDialog();
});

// 창으로 돌아오면 다시 읽는다. 인증 창을 닫고 돌아온 때는 바꾸기가 끝난 뒤에 읽는다.
window.__TAURI__.event.listen("tauri://focus", async () => {
  if (isWaiting() || s.reading || !s.view) return;
  await read();
  if (isConfirming()) refreshPreview();
});

read();
