// 실행 파일에 들어가는 크레이트의 라이선스 원문을 모아 THIRD_PARTY_LICENSES.txt를 만든다.
// Cargo.lock이 바뀌면 저장소 맨 위에서 `node scripts/licenses.mjs`로 다시 만든다.
// cargo-about은 이름이 특이한 라이선스 파일을 놓치고 저작권자가 빈 양식을 넣어 쓰지 않는다.

import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const OUTPUT = "THIRD_PARTY_LICENSES.txt";
const TARGETS = ["aarch64-apple-darwin", "x86_64-apple-darwin", "x86_64-pc-windows-msvc"];
const LICENSE_FILE = /^(licen[sc]e|copying|copyright|notice|unlicense)/i;
/** 배포된 크레이트에 라이선스 파일이 없으면 원본 저장소에서 받는다. */
const UPSTREAM = {
  "https://github.com/madsmtm/objc2": ["LICENSE.md", "LICENSE-MIT.txt"],
  "https://github.com/wravery/webview2-rs": ["LICENSE"],
  "https://github.com/dropbox/rust-alloc-no-stdlib": ["LICENSE"],
};

const cargo = (...args) => execFileSync("cargo", [...args, "--locked"], { encoding: "utf8", maxBuffer: 2 ** 28 });

const used = new Set(
  TARGETS.flatMap((target) =>
    cargo("tree", "--workspace", "-e", "normal,no-proc-macro", "--target", target, "--prefix", "none", "-f", "{p}")
      .split("\n")
      .map((line) => line.split(" ").slice(0, 2).join(" ")),
  ),
);
const crates = JSON.parse(cargo("metadata", "--format-version", "1"))
  .packages.filter((p) => p.source && used.has(`${p.name} v${p.version}`))
  .sort((a, b) => a.name.localeCompare(b.name, "en") || a.version.localeCompare(b.version, "en"));

async function download(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  return response.text();
}

async function licenseTexts({ name, manifest_path, repository }) {
  const folder = dirname(manifest_path);
  const files = readdirSync(folder, { withFileTypes: true }).filter((f) => f.isFile() && LICENSE_FILE.test(f.name));
  if (files.length > 0) return files.map((f) => readFileSync(join(folder, f.name), "utf8"));
  const upstream = UPSTREAM[repository];
  if (!upstream) throw new Error(`${name}: 라이선스 파일이 없음 (${repository})`);
  const raw = repository.replace("github.com", "raw.githubusercontent.com");
  return Promise.all(upstream.map((file) => download(`${raw}/HEAD/${file}`)));
}

/** 같은 원문은 한 번만 싣는다. */
const users = new Map();
for (const crate of crates)
  for (const text of await licenseTexts(crate)) {
    const body = text.replace(/\r\n?/g, "\n").replace(/[ \t]+$/gm, "").replace(/^\n+|\n+$/g, "");
    users.set(body, (users.get(body) ?? new Set()).add(`${crate.name} ${crate.version}`));
  }

const line = "=".repeat(80);
const list = crates.map((c) => `- ${c.name} ${c.version} | ${c.license ?? "아래 원문 참고"} | ${c.repository ?? `https://crates.io/crates/${c.name}`}`);
const texts = [...users].map(([body, names]) => `${line}\n${[...names].join(", ")}\n${line}\n\n${body}\n`);
writeFileSync(
  OUTPUT,
  `Hossam Firewall에 들어가는 외부 라이브러리의 라이선스

macOS와 Windows 실행 파일에 들어가는 Rust 크레이트 ${crates.length}개의 목록과 라이선스 원문임
각 크레이트의 소스 코드는 아래 주소나 https://crates.io/crates/<이름>/<버전>에서 받을 수 있음

${list.join("\n")}

${texts.join("\n")}`,
);
console.log(`${OUTPUT}: 크레이트 ${crates.length}개, 원문 ${users.size}개`);
