// 예시 값으로 화면 글을 만들어 본다. 창을 띄우거나 방화벽을 읽지 않는다.

import assert from "node:assert/strict";
import test from "node:test";
import * as views from "../ui/views.js";
import { address, conclusion, differences, josa, portText, recordState, stateWords } from "../ui/words.js";

const PAGES = ["status", "find", "ports", "apps", "firewall", "history", "protect"];
const SERVER = { macos: "/Applications/예시서버.app", windows: "C:\\예시\\예시서버.exe" };

const section = (items, more = {}) => ({ state: "ok", items, ...more });
const check = (name, state = "ok", more = {}) => ({ name, state, ...more });

function example(platform, change = {}) {
  const mac = platform === "macos";
  const program = SERVER[platform];
  const status = mac
    ? {
        app_firewall: { state: "on", block_all: false, stealth: false },
        pf: { state: "not_checked", reason: "needs_admin" },
      }
    : {
        profiles: [
          { profile: "domain", enabled: true, current: false },
          { profile: "private", enabled: true, current: true },
          { profile: "public", enabled: false, current: false },
        ],
        group_policy: false,
      };
  const checks = mac
    ? [check("listener", "ok", { program }), check("pf", "not_checked", { reason: "needs_admin" }), check("app_firewall", "ok", { program })]
    : [check("listener", "ok", { program }), check("profile"), check("block_rule"), check("allow_rule", "ok", { sources: ["예시 규칙"] })];
  const verdict = mac ? "no_block_in_checked_scope" : "firewall_not_cause";
  const rule = { port: "8080", protocol: "tcp", blocks: true, own: true, source: "예시 규칙", keep: true };
  const s = {
    platform,
    page: "status",
    readAt: "10:15",
    reading: null,
    changed: [],
    busy: null,
    find: { port: "", result: null },
    query: "",
    folded: [],
    skipped: false,
    setup: { open: false, chosen: [], extra: [] },
    view: {
      platform,
      firewall: {
        Ok: {
          status,
          pf_read_at: null,
          waiting: section([
            { port: 8080, protocol: "both", addresses: ["*"], local_only: false, program, diagnosis: { port: 8080, verdict, checks } },
          ]),
          rules: section(mac ? [] : [rule]),
          apps: section([{ name: "예시서버", path: program, state: "allowed" }]),
        },
      },
      protect: {
        Ok: {
          setup: "registered",
          protected: [
            { type: "port", port: 22, note: "SSH", builtin: true },
            { type: "app", path: program, note: "예시", builtin: false },
          ],
        },
      },
      records: {
        Ok: [
          {
            id: 1,
            time: "2026-12-22T10:15:00+09:00",
            via: "gui",
            action: "port_close",
            target: { port: 8080, protocol: "both" },
            status: "applied",
            undoable: true,
            label: "8080번 포트 닫기",
          },
        ],
      },
    },
  };
  return Object.assign(s, change);
}

const dialog = (change, more = {}) => ({
  kind: "change",
  stage: "confirm",
  title: "예시",
  change,
  keep: false,
  typed: "",
  port: String(change.target.port ?? ""),
  preview: { change, before: null, after: null, hits: [], installs: [] },
  ...more,
});

/** 빠진 값이 글자로 새어 나오지 않았는지 본다. */
function clean(content) {
  const text = String(content);
  assert.doesNotMatch(text, /undefined|\[object|NaN|>null</);
  return text;
}

for (const platform of ["macos", "windows"]) {
  test(`${platform}: 화면 7개`, () => {
    for (const page of PAGES) clean(views.root(example(platform, { page })));
  });

  test(`${platform}: 읽는 중, 멈춤, 읽지 못함`, () => {
    assert.match(clean(views.root(example(platform, { view: null, reading: { step: 1, slow: true } }))), /진행 중/);
    assert.match(clean(views.root(example(platform, { view: null }))), /읽기를 멈췄습니다/);
    const s = example(platform);
    s.view.firewall = { Err: { code: "firewall_unavailable", message: "예시" } };
    for (const page of PAGES) clean(views.root({ ...s, page }));
  });

  test(`${platform}: 빈 상태와 안내 줄`, () => {
    const s = example(platform, { changed: ["앱 방화벽이 켜짐에서 꺼짐으로 바뀜"], busy: {} });
    const data = s.view.firewall.Ok;
    data.waiting = section([]);
    data.apps = section([], { not_checked: [{ rule: "예시 규칙", field: "ports", reason: "예시" }] });
    s.view.records.Ok = [];
    s.view.protect.Ok.setup = "untrusted";
    for (const page of PAGES) clean(views.root({ ...s, page }));
    const apps = clean(views.root({ ...s, page: "apps" }));
    for (const words of ["앱 밖에서 바뀌었습니다", "일부만 읽었습니다", "다른 변경이 진행 중입니다", "보호 목록 파일을 믿을 수 없습니다"])
      assert.ok(apps.includes(words), words);
  });

  test(`${platform}: 확인 대화상자와 그 뒤 단계`, () => {
    const s = example(platform);
    const path = SERVER[platform];
    const changes = [
      { action: "port_open", target: { port: 8080, protocol: "both" } },
      { action: "port_close", target: { port: 8080, protocol: "tcp" } },
      { action: "app_allow", target: { path } },
      { action: "app_block", target: { path } },
      { action: "rule_disable", target: { rules: [{ name: "예시 규칙", protocol: 6, program: path }] } },
      { action: "firewall_set", target: platform === "windows" ? { profile: "public", enabled: false } : { enabled: false } },
      { action: "block_all_set", target: { enabled: true } },
      { action: "stealth_set", target: { enabled: true } },
    ];
    for (const change of changes) {
      clean(views.dialog(dialog(change), s));
      for (const stage of ["checking", "waiting", "applying"]) clean(views.dialog(dialog(change, { stage }), s));
      for (const code of ["auth_failed", "verify_failed", "io_error"])
        clean(views.dialog(dialog(change, { stage: "failed", error: { code, message: "예시" } }), s));
    }
    const undo = { action: "undo", target: { record: 1 } };
    const more = { original: changes[1], recordText: "8080번 포트 닫기" };
    clean(views.dialog(dialog(undo, { ...more, preview: { ...dialog(undo).preview, after: { blocked: false, rules: [] } } }), s));
    const details = { recorded: { blocked: true, rules: [] }, now: { blocked: false, rules: [] } };
    clean(views.dialog(dialog(undo, { ...more, stage: "changed", error: { code: "changed_elsewhere", details } }), s));
  });
}

test("맥 포트 규칙을 읽기 전에는 열렸다고 하지 않는다", () => {
  const text = clean(views.root(example("macos")));
  assert.match(text, /확인 안 함/);
  assert.doesNotMatch(text, />열림</);
  const change = { action: "port_close", target: { port: 8080, protocol: "both" } };
  assert.match(clean(views.dialog(dialog(change), example("macos"))), /확인 안 함<\/span> →/);
});

test("보호 대상을 막을 때는 똑같이 입력해야 단추가 켜진다", () => {
  const change = { action: "port_close", target: { port: 22, protocol: "both" } };
  const d = dialog(change);
  d.preview.hits = [{ type: "port", port: 22, note: "SSH", builtin: true }];
  assert.equal(views.canSubmit(d), false);
  assert.match(clean(views.dialog(d, example("macos"))), /data-do="submit" disabled/);
  assert.equal(views.canSubmit({ ...d, typed: "2" }), false);
  assert.equal(views.canSubmit({ ...d, typed: "22" }), true);
  assert.equal(views.canSubmit({ ...d, preview: null }), false);
});

test("보호 목록을 등록하기 전에만 첫 실행 화면이 나온다", () => {
  const s = example("macos");
  assert.equal(views.needsSetup(s), false);
  s.view.protect.Ok.setup = "pending";
  assert.equal(views.needsSetup(s), true);
  assert.match(clean(views.root(s)), /원격 접속에 쓰는 것을 골라 주세요/);
  s.skipped = true;
  assert.match(clean(views.root(s)), /id="side-pending">등록 안 함/);
});

test("연결을 기다리는 포트를 프로그램을 아는지로 나눈다", () => {
  for (const page of ["status", "find", "ports"]) {
    const s = example("windows", { page });
    const { waiting } = s.view.firewall.Ok;
    const [known] = waiting.items;
    const row = (port, program) => ({ ...known, port, program });
    const sections = () => {
      const text = clean(views.root(s));
      return text
        .split("<h3>")
        .slice(1)
        .map((part) => [part.match(/>([^<]+)<\/button><\/h3>/)[1], [...part.matchAll(/<tr><td[^>]*>(\d+)<\/td>/g)].map((m) => m[1])]);
    };
    waiting.items = [row(5001, null), row(5002, known.program), row(5003, null), row(5004, known.program)];
    assert.deepEqual(sections(), [
      ["확인 가능한 프로그램 2개", ["5002", "5004"]],
      ["알 수 없는 프로그램 2개", ["5001", "5003"]],
    ], page);
    waiting.items = [row(5001, null)];
    assert.deepEqual(sections(), [["알 수 없는 프로그램 1개", ["5001"]]], page);
    waiting.items = [];
    assert.deepEqual(sections(), [], page);
  }
});

test("섹션은 처음에 펼쳐져 있고 접을 수 있다", () => {
  const s = example("windows");
  const text = clean(views.root(s));
  assert.match(text, /id="fold-known"[^>]* aria-expanded="true"/);
  assert.match(text, /<div id="waiting-known">/);
  const folded = clean(views.root({ ...s, folded: ["known"] }));
  assert.match(folded, /id="fold-known"[^>]* aria-expanded="false"/);
  assert.match(folded, /<div id="waiting-known" hidden>/);
});

test("인증 취소는 실패로 보이지 않는다", () => {
  const change = { action: "port_close", target: { port: 58080, protocol: "tcp" } };
  const canceled = { stage: "failed", error: { code: "auth_canceled", message: "예시" } };
  const show = (more) => clean(views.dialog(dialog(change, { ...canceled, ...more }), example("macos")));
  assert.match(show({}), /취소했습니다.*58080번은 바뀌지 않았습니다/s);
  assert.match(show({ kind: "pf" }), /포트 규칙을 읽지 않았습니다/);
  assert.match(show({ kind: "save" }), /보호 목록은 바뀌지 않았습니다/);
  assert.doesNotMatch(show({}), /관리자인지|못했습니다|class="notice/);
  assert.match(show({ error: { code: "auth_failed", message: "예시" } }), /관리자 인증을 받지 못했습니다/);
});

test("불편한 점 보내기는 단계마다 할 수 있는 것만 보인다", () => {
  const s = example("macos");
  const d = { kind: "feedback", step: "write", title: "제목", body: "<b>내용", about: "앱 1.0 · OS 1", account: "no" };
  const show = (more) => clean(views.dialog({ ...d, ...more }, s));
  const enabled = (text, act) => new RegExp(`data-do="${act}"(?![^>]*disabled)`).test(text);

  const write = show({});
  assert.match(write, /공개 이슈로 등록됩니다/);
  assert.match(write, /이것뿐입니다\): 앱 1\.0 · OS 1/);
  assert.match(write, /&lt;b&gt;내용/);
  assert.match(write, /전송할 때 로그인/);
  assert.ok(enabled(write, "feedback-send") && enabled(write, "close"));
  assert.doesNotMatch(write, /로그아웃/);
  assert.ok(!enabled(show({ title: " " }), "feedback-send"));
  assert.ok(enabled(show({ account: "yes" }), "feedback-sign-out"));
  assert.match(show({ account: "until_exit" }), /앱을 끄면 로그아웃/);

  const login = show({ step: "login", code: "ABCD-1234" });
  assert.match(login, /ABCD-1234/);
  assert.match(login, /id="feedback-title"[^>]* readonly/);
  assert.ok(enabled(login, "feedback-cancel") && !enabled(login, "feedback-send"));
  assert.ok(!enabled(show({ step: "posting" }), "feedback-cancel"));

  assert.match(show({ status: { number: 12 } }), /보냈습니다.*data-page="issue"[^>]*>이슈 #12 보기/);
  assert.match(show({ status: { text: "예시", maybe: true } }), /이미 등록됐을 수 있습니다.*data-page="issues"/);
  const again = show({ step: "again" });
  for (const act of ["feedback-page", "feedback-again", "feedback-clear", "feedback-back"]) assert.ok(enabled(again, act), act);
});

test("맥: 재부팅까지만 연 포트는 다시 닫힌다고 알린다", () => {
  const s = example("macos", { page: "ports" });
  const { Ok } = s.view.firewall;
  Ok.pf_read_at = "2026-12-22T10:15:00+09:00";
  Ok.rules = section([{ port: "8080", protocol: "tcp", blocks: false, own: true, source: "예시", keep: true }]);
  const text = clean(views.root(s));
  assert.match(text, /지금 열림, 재부팅하면 다시 닫힘/);
  assert.match(text, /data-keep="true"[^>]*>계속 열기</);
});

test("왼쪽 메뉴는 단추다", () => {
  const text = clean(views.root(example("windows", { page: "ports" })));
  for (const page of PAGES) assert.match(text, new RegExp(`<button type="button" id="side-${page}" data-do="go" data-page="${page}"`));
  assert.match(text, /id="side-manual" data-do="feedback-page" data-page="manual">도움말</);
  assert.equal(text.match(/aria-current="page"/g).length, 1);
});

test("포트 번호가 없으면 바뀔 내용을 보이지 않는다", () => {
  const change = { action: "port_open", target: { port: 0, protocol: "both" } };
  const empty = clean(views.dialog(dialog(change, { port: "", preview: null }), example("windows")));
  assert.match(empty, /포트 번호를 넣으세요/);
  assert.match(empty, /data-do="submit" disabled>열기</);
  assert.doesNotMatch(empty, /바깥 접속|앱 방화벽/);
  const wrong = dialog(change, { port: "0", preview: null, problem: "예시 오류" });
  assert.match(clean(views.dialog(wrong, example("windows"))), /role="alert">예시 오류/);
});

test("긴 칸은 줄이고 전체를 title로 보인다", () => {
  const addresses = ["192.0.2.1", "192.0.2.2", "2001:db8::1"];
  assert.equal(address({ addresses }), "192.0.2.1 외 2개");
  assert.equal(address({ addresses: ["192.0.2.1"] }), "192.0.2.1");
  const s = example("windows");
  s.view.firewall.Ok.waiting.items[0].addresses = addresses;
  assert.match(clean(views.root(s)), /title="192\.0\.2\.1, 192\.0\.2\.2, 2001:db8::1"/);
});

test("줄여 나온 포트 이름은 윈도우에서 보이는 이름으로 바꾼다", () => {
  assert.equal(portText("Ply2Disc"), "PlayToDiscovery");
  assert.equal(portText("80,IPHTTPS"), "80, IPHTTPSIn");
  assert.equal(portText("Teredo"), "Teredo");
});

test("다른 프로그램이 정한 이름은 이스케이프한다", () => {
  const s = example("windows", { page: "apps" });
  s.view.firewall.Ok.apps.items[0].name = '<img src=x onerror="1">';
  assert.doesNotMatch(String(views.root(s)), /<img/);
});

test("원인 찾기 결론은 막은 쪽을 가리킨다", () => {
  const checks = [check("listener"), check("block_rule", "blocked", { sources: ["예시"], rules: [{ name: "예시", protocol: 6 }] })];
  assert.match(conclusion({ verdict: "blocked_by_rule", checks })[1], /차단 규칙 1개/);
  const s = example("windows", { page: "find" });
  s.find = { port: "8080", at: "10:15", result: { port: 8080, verdict: "blocked_by_rule", checks } };
  assert.match(clean(views.root(s)), /차단 규칙 1개 끄기/);
});

test("앱 밖에서 바뀐 값을 찾는다", () => {
  const before = example("macos").view.firewall.Ok;
  const after = example("macos").view.firewall.Ok;
  assert.deepEqual(differences(before, after), []);
  after.status.app_firewall.state = "off";
  assert.deepEqual(differences(before, after), ["앱 방화벽이 켜짐에서 꺼짐으로 바뀜"]);
});

test("받침에 맞는 조사", () => {
  assert.equal(josa("예시서버", "을/를"), "예시서버를");
  assert.equal(josa("8080번", "을/를"), "8080번을");
});

test("보호 앱은 경로를 적는 방법이 달라도 같은 앱이다", () => {
  const windows = example("windows", { page: "apps" });
  windows.view.firewall.Ok.apps.items[0].path = SERVER.windows.toLowerCase();
  assert.match(clean(views.root(windows)), /보호 앱.*8080/s);
  const mac = example("macos", { page: "apps" });
  mac.view.firewall.Ok.apps.items[0].path = SERVER.macos.normalize("NFD");
  assert.match(clean(views.root(mac)), /보호 앱/);
});

test("막히는지 볼 수 없는 보호 대상은 까닭을 보인다", () => {
  const change = { action: "port_close", target: { port: 7000, protocol: "tcp" } };
  const hit = { type: "app", path: SERVER.macos, note: "예시", builtin: false };
  const show = (unsure, found) => {
    const d = dialog(change, { found });
    d.preview.hits = [{ ...hit, unsure }];
    return clean(views.dialog(d, example("macos")));
  };
  assert.match(show(true), /볼 수 없어 막힐 수 있는 것으로/);
  assert.doesNotMatch(show(false), /볼 수 없어|관리자 권한으로 다시 보니/);
  assert.match(show(false, [hit]), /관리자 권한으로 다시 보니.*다시 입력하세요/s);
});

test("맥 포트 규칙은 읽은 뒤에도 다시 읽을 수 있다", () => {
  const s = example("macos");
  s.view.firewall.Ok.pf_read_at = "2026-12-22T10:15:00+09:00";
  for (const page of ["status", "ports"]) assert.match(clean(views.root({ ...s, page })), /data-do="read-pf"[^>]*>포트 규칙 다시 읽기/);
  const { diagnosis } = s.view.firewall.Ok.waiting.items[0];
  const checks = diagnosis.checks.map((c) => (c.name === "pf" ? check("pf") : c));
  s.find = { port: "8080", protocol: "tcp", at: "10:20", result: { port: 8080, verdict: "firewall_not_cause", checks } };
  const text = clean(views.root({ ...s, page: "find" }));
  assert.match(text, /10:20에 검사함 · 포트 규칙 10:15/);
  assert.match(text, /data-do="read-pf" data-port="8080" data-protocol="tcp">/);
});

test("원인 찾기는 어느 프로토콜의 결론인지 알린다", () => {
  const s = example("windows", { page: "find" });
  const checks = [check("listener"), check("allow_rule", "blocked", { reason: "no_allow_rule" })];
  s.find = { port: "53", at: "10:15", result: { port: 53, protocol: "tcp", verdict: "no_allow_rule", checks } };
  assert.match(clean(views.root(s)), /더 막힌 쪽인 TCP의 결과/);
});

test("첫 실행 화면은 시스템 서비스를 포트마다 보인다", () => {
  const s = example("macos");
  s.view.protect.Ok = { setup: "pending", protected: [{ type: "port", port: 22, note: "SSH", builtin: true }] };
  const { waiting } = s.view.firewall.Ok;
  const [known] = waiting.items;
  const service = (port) => ({ ...known, port, protocol: "tcp", program: "/sbin/launchd" });
  waiting.items = [known, service(22), service(5900), service(445)];
  assert.deepEqual(views.candidates(s).map((c) => c.name), ["예시서버.app", "화면 공유", "파일 공유"]);
  const extra = { type: "port", port: 8080, note: "직접 적음", builtin: false };
  s.setup = { open: true, chosen: ["/sbin/launchd:5900", SERVER.macos], extra: [extra] };
  const items = views.setupItems(s);
  assert.equal(items[0], extra);
  assert.deepEqual(items.map((i) => i.port ?? "앱"), [8080, "앱", 8080, 5900]);
  assert.match(clean(views.root(s)), /예시서버\.app 외 2개 등록/);
  assert.doesNotMatch(clean(views.root(s)), /일부만 읽었습니다/);
  Object.assign(waiting, { state: "not_checked", reason: "needs_admin" });
  assert.match(clean(views.root(s)), /일부만 읽었습니다.*data-do="read-pf"/s);
});

test("앱 확인 창은 핵심 기능이 읽은 지금 값을 보인다", () => {
  const change = { action: "app_allow", target: { path: "/opt/example/none" } };
  const d = dialog(change);
  d.preview.before = { app: "blocked", rules: [] };
  assert.match(clean(views.dialog(d, example("macos"))), /차단<\/span> → <span class="ok">허용/);
});

test("앱 목록은 지금 네트워크의 규칙이 아니면 알린다", () => {
  const s = example("windows", { page: "apps" });
  s.view.firewall.Ok.apps.items[0].limited = "other_profile";
  assert.match(clean(views.root(s)), /<small>다른 프로필<\/small>/);
});

test("맥은 함께 바뀌는 스위치까지 보인다", () => {
  const before = { enabled: true, block_all: true, stealth: true };
  const change = { action: "block_all_set", target: { enabled: false } };
  const d = dialog(change);
  d.preview.before = before;
  assert.match(clean(views.dialog(d, example("macos"))), /켜짐<\/span> → <span class="">꺼짐/);
  assert.equal(stateWords(before, false)[1], "앱 방화벽 켜짐, 모두 차단 켜짐, 은신 모드 켜짐");
  assert.equal(stateWords({ enabled: false }, false)[1], "꺼짐");
});

test("기록의 상태를 사실대로 적는다", () => {
  const word = (record) => recordState(record)[1];
  assert.equal(word({ status: "expired", action: "port_open" }), "재부팅으로 끝남");
  assert.equal(word({ status: "expired", action: "port_close" }), "재부팅으로 풀림");
  assert.equal(word({ status: "running" }), "진행 중");
  const s = example("macos", { page: "history" });
  const [record] = s.view.records.Ok;
  s.view.records.Ok = [{ ...record, status: "failed", error: "pf_failed" }];
  assert.match(clean(views.root(s)), /data-do="undo"/);
  s.view.records.Ok = [{ ...record, undoable: false }];
  s.view.unreadable = [2, 5];
  const text = clean(views.root(s));
  assert.doesNotMatch(text, /data-do="undo"/);
  assert.match(text, /기록 2건을 읽지 못해.*2, 5번째 줄/s);
});

test("끝났는지 모르는 변경은 실패라고 하지 않는다", () => {
  const change = { action: "port_close", target: { port: 8080, protocol: "tcp" } };
  const error = { code: "result_unknown", message: "예시", next: "예시" };
  const text = clean(views.dialog(dialog(change, { stage: "failed", error }), example("macos")));
  assert.match(text, /결과를 확인하지 못했습니다/);
  assert.doesNotMatch(text, /다시 시도/);
});

test("다른 사용자의 프로그램을 못 읽었으면 쓰는 프로그램이 없다고 하지 않는다", () => {
  const change = { action: "port_close", target: { port: 58081, protocol: "both" } };
  const s = example("macos");
  assert.match(clean(views.dialog(dialog(change), s)), /쓰는 프로그램.*없음/s);
  Object.assign(s.view.firewall.Ok.waiting, { state: "not_checked", reason: "needs_admin" });
  assert.match(clean(views.dialog(dialog(change), s)), /쓰는 프로그램[^가-힣]*확인 안 함/);
});
