// 화면 조각을 글로 만든다. 끼워 넣은 값은 모두 이스케이프한다.
// 앱 이름과 규칙 이름은 다른 프로그램이 정한 글이라 그대로 넣으면 안 된다.

class Safe {
  constructor(text) {
    this.text = text;
  }
  toString() {
    return this.text;
  }
}

const ENTITIES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

function put(value) {
  if (value == null || value === false || value === true) return "";
  if (value instanceof Safe) return value.text;
  if (Array.isArray(value)) return value.map(put).join("");
  return String(value).replace(/[&<>"']/g, (c) => ENTITIES[c]);
}

export function html(parts, ...values) {
  return new Safe(parts.reduce((text, part, i) => text + put(values[i - 1]) + part));
}
