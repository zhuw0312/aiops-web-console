import {CONSOLE_ORIGIN, JUMPSERVER_ORIGIN} from "./config.js";
import {assertConsoleSender, uploadTarget, authenticationCookies, isJumpServerCookie} from "./policy.js";

async function jumpServerCookies(store) {
  // Query the whole cookie store, then constrain the result to the configured
  // JumpServer host. A URL-scoped query also applies the cookie Path rule and
  // can therefore miss an authenticated session whose cookies were issued for
  // /ui/ (or another path) even though the user is visibly logged in.
  const relevant = cookie => isJumpServerCookie(cookie, JUMPSERVER_ORIGIN);
  const cookies = (await chrome.cookies.getAll({storeId: store.id})).filter(relevant);
  const tabs = await chrome.tabs.query({url: JUMPSERVER_ORIGIN + "/*", windowType: "normal"});
  for (const tab of tabs) {
    if (!Number.isInteger(tab.id) || !store.tabIds.includes(tab.id)) continue;
    try {
      const partitionKey = await chrome.cookies.getPartitionKey({tabId: tab.id, frameId: 0});
      const partitioned = await chrome.cookies.getAll({storeId: store.id, partitionKey});
      cookies.push(...partitioned.filter(relevant));
    } catch {
      // Older Chrome releases have no partition-key API; unpartitioned cookies
      // above remain sufficient for those versions.
    }
  }
  const unique = new Map();
  for (const cookie of cookies) {
    const key = `${cookie.name}\n${cookie.value}\n${cookie.partitionKey?.topLevelSite || ""}`;
    unique.set(key, cookie);
  }
  return [...unique.values()];
}

async function handle(message, sender) {
  assertConsoleSender(sender, CONSOLE_ORIGIN, chrome.runtime.id);
  if (message.action === "status") {
    const stores = await chrome.cookies.getAllCookieStores();
    const store = stores.find(item => item.tabIds.includes(sender.tab.id));
    const cookies = store ? await jumpServerCookies(store) : [];
    return {
      version: chrome.runtime.getManifest().version,
      cookie_names: [...new Set(cookies.map(cookie => cookie.name))].sort()
    };
  }
  if (message.action === "start") {
    await chrome.tabs.create({url: JUMPSERVER_ORIGIN + "/core/auth/login/", active: true});
    return {started: true};
  }
  if (message.action !== "sync") throw new Error("不支持的扩展操作。");

  const target = uploadTarget(message.challenge, CONSOLE_ORIGIN);
  const stores = await chrome.cookies.getAllCookieStores();
  const store = stores.find(item => item.tabIds.includes(sender.tab.id));
  if (!store) throw new Error("无法确定当前 Chrome 用户的会话，请刷新控制台。");
  const cookies = await jumpServerCookies(store);
  const cookie = authenticationCookies(cookies);
  return {
    upload: {
      target,
      bridge_secret: message.challenge.bridge_secret,
      cookie
    }
  };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handle(message, sender)
    .then(data => sendResponse({ok: true, data}))
    .catch(error => sendResponse({ok: false, error: error.message}));
  return true;
});
