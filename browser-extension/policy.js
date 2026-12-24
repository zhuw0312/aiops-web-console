export function assertConsoleSender(sender, expectedOrigin, extensionID) {
  if (!sender || sender.id !== extensionID || sender.frameId !== 0 || !sender.tab || sender.tab.incognito) {
    throw new Error("请在普通 Chrome 窗口的控制台页面操作。");
  }
  const url = new URL(sender.url);
  if (url.origin !== expectedOrigin || url.protocol !== "https:") {
    throw new Error("控制台地址不在扩展允许范围内。");
  }
}

export function uploadTarget(challenge, origin) {
  if (!challenge || !/^[a-f0-9]{64}$/.test(challenge.bridge_id || "") ||
      !/^[a-f0-9]{64}$/.test(challenge.bridge_secret || "")) {
    throw new Error("登录同步挑战无效，请重新点击同步。");
  }
  const path = `/api/jumpserver-login/bridge/sessions/${challenge.bridge_id}/cookie`;
  if (challenge.upload_url !== path) throw new Error("登录同步地址无效。");
  const expiry = Date.parse(challenge.expires_at);
  if (!Number.isFinite(expiry) || expiry <= Date.now()) throw new Error("登录同步挑战已过期。");
  return origin + path;
}

export function isJumpServerCookie(cookie, origin) {
  const expectedHost = new URL(origin).hostname.toLowerCase();
  const domain = String(cookie?.domain || "").toLowerCase().replace(/^\./, "");
  if (expectedHost === domain) return true;
  return cookie?.secure === true && expectedHost.endsWith(`.${domain}`);
}

export function authenticationCookies(cookies) {
  const pairs = new Map();
  for (const cookie of cookies) {
    const match = /^([A-Za-z0-9_.-]{0,128})(sessionid|csrftoken)$/.exec(cookie.name);
    if (!match) continue;
    if (!cookie.value || /[;\r\n\x00-\x20\x7f]/.test(cookie.value)) {
      throw new Error("JumpServer 登录信息格式无效。");
    }
    const prefix = match[1];
    const kind = match[2];
    const pair = pairs.get(prefix) || new Map();
    if (pair.has(kind) && pair.get(kind).value !== cookie.value) {
      throw new Error("存在多个同名 JumpServer 会话，请退出后重新登录。");
    }
    pair.set(kind, {name: cookie.name, value: cookie.value});
    pairs.set(prefix, pair);
  }
  const complete = [...pairs.values()].filter(pair => pair.has("sessionid") && pair.has("csrftoken"));
  if (complete.length === 0) {
    throw new Error("尚未发现 JumpServer 登录态，请先在此 Chrome 窗口登录。");
  }
  if (complete.length !== 1) {
    throw new Error("发现多个 JumpServer 登录态，请退出其他同域会话后重试。");
  }
  const pair = complete[0];
  return [pair.get("sessionid"), pair.get("csrftoken")]
    .map(cookie => `${cookie.name}=${cookie.value}`)
    .join("; ");
}
