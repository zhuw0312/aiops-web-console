import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const source = html.match(/function extensionRequestID\(\) \{[\s\S]*?\n    \}/)?.[0];

test("extension request IDs work when randomUUID is unavailable", () => {
  assert.ok(source, "extensionRequestID function is present");
  const context = {
    globalThis: {crypto: {getRandomValues(bytes) { bytes.fill(0xab); return bytes; }}},
    Uint8Array,
    Date,
    Math
  };
  vm.runInNewContext(`${source}; result = extensionRequestID();`, context);
  assert.match(context.result, /^[a-f0-9-]{20,64}$/);
  assert.equal(context.result.length, 36);
});
