import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const start = html.indexOf("    function failureLogExcerpt(value) {");
const end = html.indexOf("    function renderSelectedLogs() {", start);
const context = vm.createContext({});
vm.runInContext(html.slice(start, end), context);

test("failure excerpts locate root causes with line numbers and omit unrelated progress", () => {
  const lines = Array.from({length: 150}, (_, i) => `progress ${i}`);
  lines[60] = "\x1b[31mERROR start failed\x1b[0m";
  lines[63] = "Caused by: java.net.ConnectException: Connection refused";
  const result = context.failureLogExcerpt(lines.join("\n"));
  assert.ok(result.includes("61: ERROR start failed"));
  assert.ok(result.includes("64: Caused by: java.net.ConnectException: Connection refused"));
  assert.ok(!result.includes("\x1b"));
  assert.ok(!result.includes("progress 149"));
});

test("logs without recognized errors show a bounded tail", () => {
  const result = context.failureLogExcerpt(Array.from({length: 100}, (_, i) => `line-${i}`).join("\n"));
  assert.ok(result.includes("100: line-99"));
  assert.ok(!result.includes("1: line-0"));
  assert.equal(result.split("\n").length, 20);
});
