// 가짜 화면과 가짜 핵심 기능으로 app.js의 흐름을 본다. 창을 띄우거나 방화벽을 읽지 않는다.

import assert from "node:assert/strict";
import test from "node:test";

const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

class Element {
  constructor() {
    Object.assign(this, { listeners: {}, innerHTML: "", open: false, hidden: false, dataset: {} });
  }
  addEventListener(name, listener) {
    (this.listeners[name] ??= []).push(listener);
  }
  emit(name, event = {}) {
    for (const listener of this.listeners[name] ?? []) listener({ preventDefault() {}, ...event });
  }
  contains = () => false;
  setAttribute() {}
  showModal() {
    this.open = true;
  }
  /** 진짜 dialog처럼 닫힌 것을 나중에 알린다. */
  close() {
    if (!this.open) return;
    this.open = false;
    setTimeout(() => this.emit("close"));
  }
}

const elements = new Map();
const element = (id) => elements.get(id) ?? elements.set(id, new Element()).get(id);
const page = Object.assign(new Element(), {
  getElementById: (id) => (id === "pane" ? null : element(id)),
  querySelector: () => null,
  querySelectorAll: () => [],
  activeElement: null,
});

const protectedNow = [{ type: "port", port: 22, note: "SSH", builtin: true }];
const section = (items) => ({ state: "ok", items });
const view = {
  platform: "macos",
  firewall: {
    Ok: {
      status: { app_firewall: { state: "on", block_all: false, stealth: false }, pf: { state: "not_checked" } },
      pf_read_at: null,
      waiting: section([]),
      rules: section([]),
      apps: section([]),
    },
  },
  protect: { Ok: { setup: "registered", protected: protectedNow } },
  records: { Ok: [] },
  unreadable: [],
};

const calls = [];
const answers = {
  read: () => view,
  preview: ({ change, found }) => ({ change, before: null, after: null, hits: found, installs: [] }),
};
const core = {
  Channel: class {},
  invoke: async (command, values) => {
    calls.push([command, values]);
    return answers[command](values);
  },
};
Object.assign(globalThis, {
  document: page,
  localStorage: { getItem: () => null, setItem() {} },
  window: Object.assign(new Element(), { __TAURI__: { core, event: { listen() {} } } }),
});
await import("../ui/app.js");
await tick();

const box = element("dialog");
const press = async (act, data = {}) => {
  page.emit("click", { target: { closest: () => ({ dataset: { do: act, ...data } }) } });
  await tick();
};
const type = async (id, value) => {
  page.emit("input", { target: { id, value } });
  await tick();
};
const last = (command) => calls.findLast(([name]) => name === command)?.[1];

test("바꾸는 중에 Esc로 닫혀도 다시 열린다", async () => {
  let done;
  answers.apply = () => new Promise((resolve) => (done = resolve));
  await press("toggle", { action: "stealth_set", on: "on" });
  await press("submit");
  box.close();
  await tick();
  assert.ok(box.open && box.innerHTML.toString().includes("기다리는 중"));
  done({ changed: true, record: 1, warnings: [] });
  await tick();
  assert.ok(!box.open);
});

test("권한을 얻은 뒤 찾은 보호 대상은 함께 보이고 다시 입력받는다", async () => {
  const found = { type: "app", path: "/Applications/예시원격.app", note: "예시", builtin: false };
  answers.apply = () => Promise.reject({ code: "protected_found", details: [found] });
  await press("port", { op: "close", port: "7000", protocol: "tcp" });
  await press("submit");
  assert.deepEqual(last("preview").found, [found]);
  assert.match(String(box.innerHTML), /관리자 권한으로 다시 보니/);
  answers.apply = async () => ({ changed: true, record: 2, warnings: [] });
  await type("typed", "예시원격.app");
  await press("submit");
  assert.deepEqual([last("apply").found, last("apply").typed], [[found], "예시원격.app"]);
  assert.ok(!box.open);
});

test("이미 보호하는 대상은 저장하지 않고, 저장할 때는 읽었던 목록을 함께 보낸다", async () => {
  answers.save_protected = async () => null;
  await press("protect", { op: "port" });
  await type("protect-port", "22");
  await press("protect-save");
  assert.match(String(box.innerHTML), /이미 보호하는 대상입니다/);
  assert.equal(last("save_protected"), undefined);
  await type("protect-port", "7000");
  await press("protect-save");
  assert.deepEqual(last("save_protected").seen, protectedNow);
  assert.equal(last("save_protected").items.length, 2);
});

test("되돌릴 값이 이미 밖에서 바뀌었어도 대상을 알고 그 화면으로 간다", async () => {
  const target = { port: 7000, protocol: "tcp" };
  const record = { id: 3, time: "2026-01-02T03:04:05+09:00", via: "gui", action: "port_close", target, status: "applied" };
  view.records.Ok = [{ ...record, label: "포트 7000 닫기", undoable: true }];
  answers.preview = () => Promise.reject({ code: "changed_elsewhere", details: { recorded: null, now: null } });
  await press("undo", { record: "3" });
  assert.match(String(box.innerHTML), /되돌리지 않았습니다/);
  await press("show-target");
  assert.match(String(element("root").innerHTML), /<h1>포트<\/h1>/);
});
