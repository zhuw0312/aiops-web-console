"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const assert = require("assert");
const test = require("node:test");

const html = fs.readFileSync(path.join(__dirname, "..", "web", "index.html"), "utf8");
const match = html.match(/<script>([\s\S]*)<\/script>/);
assert.ok(match, "inline script missing");
new vm.Script(match[1], {filename: "web/index.html"});

assert.ok(html.includes('requestJSON("/api/jumpserver-login/url")'));
assert.ok(html.includes('requestJSON("/api/jumpserver-login/bridge/sessions"'));
assert.ok(html.includes("桥接程序"));
assert.ok(html.includes("aiops-session-bridge"));
assert.ok(html.includes('requestJSON("/api/remote-login/mode")'));
assert.ok(html.includes('mode.mode === "browser_extension"'));
assert.ok(html.includes('remoteRequest("sync",{})'));
assert.ok(!html.includes("remoteLoginPanel"));
assert.ok(!html.includes("remoteFrameImg"));
assert.ok(html.includes("X-AIOPS-Session"));
assert.ok(!html.includes("/api/runtime-mode"));
assert.ok(!html.includes("/api/browser-config"));
assert.ok(!html.includes('window.location.pathname.startsWith("/aiops/")'));

const requestSource = html.slice(html.indexOf("    function apiURL(url) {"), html.indexOf("    async function poll(id) {"));
function requestHarness() {
  const requests = [];
  const context = vm.createContext({
    Headers,
    window: {aiopsSessionToken: "test-user-session"},
    apiToken: async () => "test-admin-token",
    clearAPIToken() {},
    markAPIAuthenticated() {},
    fetch: async (url, options) => {
      requests.push({url, options});
      return {ok: true, status: 200, text: async () => '{"ok":true}'};
    }
  });
  vm.runInContext(requestSource, context);
  return {requests, request: context.requestJSON};
}

test("asset, task, polling and template requests carry admin and user session headers", async () => {
  const {requests, request} = requestHarness();
  const endpoints = ["/api/assets/search?ip=192.0.2.10", "/api/tasks", "/api/tasks/test-task", "/api/templates"];
  for (const url of endpoints) {
    const result = await request(url, url === "/api/tasks" ? {
      method: "POST", headers: {"Content-Type": "application/json"}, body: '{"action":"nginx_plan"}'
    } : undefined);
    assert.equal(result.ok, true);
  }
  assert.deepEqual(requests.map(entry => entry.url), endpoints);
  for (const {options} of requests) {
    assert.equal(options.headers.get("X-AIOPS-Token"), "test-admin-token");
    assert.equal(options.headers.get("X-AIOPS-Session"), "test-user-session");
  }
  assert.equal(requests[1].options.method, "POST");
  assert.equal(requests[1].options.headers.get("Content-Type"), "application/json");
  assert.equal(requests[1].options.body, '{"action":"nginx_plan"}');
});

test("invalid or external API addresses cannot receive authentication headers", async () => {
  const {requests, request} = requestHarness();
  for (const url of ["https://untrusted.example/api/tasks", "//untrusted.example/api", "/api-evil", "/tasks", null]) {
    await assert.rejects(request(url));
  }
  assert.equal(requests.length, 0);
});
