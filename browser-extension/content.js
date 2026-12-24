async function uploadSession(upload) {
  const target = new URL(upload?.target || "", location.origin);
  if (target.origin !== location.origin ||
      !/^\/api\/jumpserver-login\/bridge\/sessions\/[a-f0-9]{64}\/cookie$/.test(target.pathname) ||
      !/^[a-f0-9]{64}$/.test(upload?.bridge_secret || "") || typeof upload?.cookie !== "string") {
    throw new Error("登录同步地址无效。");
  }
  let response;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 40000);
  try {
    response = await fetch(target.href, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bridge " + upload.bridge_secret
      },
      body: JSON.stringify({cookie: upload.cookie}),
      signal: controller.signal
    });
  } catch {
    throw new Error("无法连接控制台。请检查 HTTPS 证书信任及服务器网络，然后重新同步。");
  } finally {
    clearTimeout(timeout);
  }
  if (!response.ok) {
    if (response.status === 401) throw new Error("JumpServer 登录态无效或已过期，请重新登录后同步。");
    throw new Error(`控制台拒绝登录同步（HTTP ${response.status}）。`);
  }
  const result = await response.json();
  if (!/^[a-f0-9]{64}$/.test(result.session_token || "") || typeof result.user?.username !== "string") {
    throw new Error("控制台返回的会话无效。");
  }
  return {
    session_token: result.session_token,
    user: {id: result.user.id, username: result.user.username},
    expires_at: result.expires_at
  };
}

window.addEventListener("message", event => {
  if (event.source !== window || event.origin !== location.origin ||
      event.data?.channel !== "aiops-extension-request") return;
  const {requestId, action, challenge} = event.data;
  if (typeof requestId !== "string" || !/^[a-f0-9-]{20,64}$/.test(requestId) ||
      !["status", "start", "sync"].includes(action)) return;
  chrome.runtime.sendMessage({action, challenge}, async result => {
    const runtimeError = chrome.runtime.lastError;
    if (!runtimeError && result?.ok && action === "sync" && result.data?.upload) {
      try {
        result = {ok: true, data: await uploadSession(result.data.upload)};
      } catch (error) {
        result = {ok: false, error: error.message};
      }
    }
    window.postMessage({
      channel: "aiops-extension-response",
      requestId,
      ...(runtimeError ? {ok: false, error: "扩展已更新，请刷新控制台后重试。"} : result)
    }, location.origin);
  });
});
