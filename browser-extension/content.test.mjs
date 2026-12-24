import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

test("sync upload runs from the HTTPS console page and returns only the verified session", async () => {
  let listener;
  let request;
  let posted;
  globalThis.location = {origin: "https://console.example.com"};
  globalThis.window = {
    addEventListener(_name, callback) { listener = callback; },
    postMessage(message, origin) { posted = {message, origin}; }
  };
  globalThis.chrome = {runtime: {
    lastError: null,
    sendMessage(_message, callback) {
      callback({ok: true, data: {upload: {
        target: "https://console.example.com/api/jumpserver-login/bridge/sessions/" + "a".repeat(64) + "/cookie",
        bridge_secret: "b".repeat(64),
        cookie: "jms_sessionid=secret; jms_csrftoken=csrf"
      }}});
    }
  }};
  globalThis.fetch = async (url, options) => {
    request = {url, options};
    return {ok: true, json: async () => ({
      session_token: "c".repeat(64), user: {id: "user-id", username: "operator"},
      expires_at: "2026-09-10T18:00:00Z"
    })};
  };

  const code = readFileSync(new URL("./content.js", import.meta.url), "utf8");
  await import("data:text/javascript," + encodeURIComponent(code));
  await listener({
    source: window, origin: location.origin,
    data: {channel: "aiops-extension-request", requestId: "a".repeat(20), action: "sync", challenge: {}}
  });
  await new Promise(resolve => setImmediate(resolve));

  assert.equal(request.url.startsWith(location.origin + "/api/jumpserver-login/bridge/sessions/"), true);
  assert.equal(request.options.method, "POST");
  assert.equal(request.options.credentials, "omit");
  assert.equal(request.options.signal instanceof AbortSignal, true);
  assert.equal(posted.origin, location.origin);
  assert.deepEqual(posted.message.data.user, {id: "user-id", username: "operator"});
  assert.equal(JSON.stringify(posted).includes("jms_sessionid"), false);
});
