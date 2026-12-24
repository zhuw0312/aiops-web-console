import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";

const code = readFileSync(new URL("./policy.js", import.meta.url), "utf8");
const {assertConsoleSender, uploadTarget, authenticationCookies, isJumpServerCookie} =
  await import("data:text/javascript," + encodeURIComponent(code));
const origin = "https://console.example.com";

test("host access is limited to the console and JumpServer cookie scopes", () => {
  const manifest = JSON.parse(readFileSync(new URL("./manifest.json", import.meta.url), "utf8"));
  assert.deepEqual(manifest.host_permissions.sort(), [
    "http://jumpserver.example.com/*",
    "https://console.example.com/*",
    "https://example.com/*",
    "https://jumpserver.example.com/*"
  ]);
  assert.deepEqual(manifest.content_scripts[0].matches, ["https://console.example.com/*"]);
});

test("only configured top-level normal-profile console pages are trusted", () => {
  const sender = {id: "extension", frameId: 0, url: origin + "/", tab: {id: 4, incognito: false}};
  assert.doesNotThrow(() => assertConsoleSender(sender, origin, "extension"));
  for (const changed of [{url: "https://attacker.example/"}, {frameId: 1}, {id: "other"},
    {tab: {id: 4, incognito: true}}, {url: "http://console.example.com/"}]) {
    assert.throws(() => assertConsoleSender({...sender, ...changed}, origin, "extension"));
  }
});

test("challenge cannot redirect cookies or place the secret in a URL", () => {
  const challenge = {
    bridge_id: "a".repeat(64), bridge_secret: "b".repeat(64),
    expires_at: new Date(Date.now() + 60000).toISOString()
  };
  challenge.upload_url = `/api/jumpserver-login/bridge/sessions/${challenge.bridge_id}/cookie`;
  assert.equal(uploadTarget(challenge, origin), origin + challenge.upload_url);
  for (const changed of [{upload_url: "https://attacker.example/"},
    {upload_url: challenge.upload_url + "?secret=x"}, {bridge_secret: "short"},
    {expires_at: "2000-01-01"}]) {
    assert.throws(() => uploadTarget({...challenge, ...changed}, origin));
  }
});

test("one complete prefixed authentication pair transfers and ambiguity is rejected", () => {
  const cookies = [{name: "tenant_sessionid", value: "tenant-session"},
    {name: "tenant_csrftoken", value: "tenant-csrf"}, {name: "analytics", value: "ignored"}];
  assert.equal(authenticationCookies(cookies), "tenant_sessionid=tenant-session; tenant_csrftoken=tenant-csrf");
  assert.equal(authenticationCookies([
    {name: "jumpserver.example.com.sessionid", value: "domain-session"},
    {name: "jumpserver.example.com.csrftoken", value: "domain-csrf"}
  ]), "jumpserver.example.com.sessionid=domain-session; jumpserver.example.com.csrftoken=domain-csrf");
  assert.throws(() => authenticationCookies(cookies.slice(1)));
  assert.throws(() => authenticationCookies([...cookies,
    {name: "jms_sessionid", value: "other-session"},
    {name: "jms_csrftoken", value: "other-csrf"}]));
  assert.throws(() => authenticationCookies([...cookies, {name: "tenant_sessionid", value: "different"}]));
  assert.throws(() => authenticationCookies([{name: "sessionid", value: "x\r\ny"}]));
});

test("JumpServer cookie filtering accepts exact-host cookies and secure parent cookies", () => {
  assert.equal(isJumpServerCookie({domain: "jumpserver.example.com", path: "/ui/", secure: true},
    "https://jumpserver.example.com"), true);
  assert.equal(isJumpServerCookie({domain: ".jumpserver.example.com", path: "/core/", secure: true},
    "https://jumpserver.example.com"), true);
  assert.equal(isJumpServerCookie({domain: ".example.com", path: "/", secure: true},
    "https://jumpserver.example.com"), true);
  assert.equal(isJumpServerCookie({domain: ".other.example", path: "/", secure: true},
    "https://jumpserver.example.com"), false);
  assert.equal(isJumpServerCookie({domain: "jumpserver.example.com", path: "/", secure: false},
    "https://jumpserver.example.com"), true);
  assert.equal(isJumpServerCookie({domain: ".example.com", path: "/", secure: false},
    "https://jumpserver.example.com"), false);
});
