import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");

function extractFunction(name, endMarker) {
  const start = html.indexOf(`    function ${name}(`);
  assert.ok(start >= 0, `missing function ${name}`);
  const end = html.indexOf(endMarker, start);
  assert.ok(end > start, `missing end marker ${endMarker} after ${name}`);
  return html.slice(start, end);
}

test("computeLineDiff detects added, deleted, and unchanged lines", () => {
  const source = extractFunction("computeLineDiff", "    function renderTemplateDiff() {");
  const context = vm.createContext({Uint16Array, Math, Array});
  vm.runInContext(source, context);
  const ops = JSON.parse(JSON.stringify(context.computeLineDiff("line1\nline2\nline3", "line1\nline2-edited\nline3\nline4")));
  assert.deepEqual(
    ops.filter(op => op.type !== "ctx"),
    [
      {type: "del", text: "line2"},
      {type: "add", text: "line2-edited"},
      {type: "add", text: "line4"}
    ]
  );
});

test("missingTemplatePlaceholders detects removed required placeholders", () => {
  const source = extractFunction("missingTemplatePlaceholders", "    function renderTemplatePlaceholders() {");
  const context = vm.createContext({});
  vm.runInContext(source, context);
  assert.deepEqual(
    context.missingTemplatePlaceholders("db.pass={{NACOS_MYSQL_PASSWORD}}\nhost={{NACOS_MYSQL_HOST}}", ["NACOS_MYSQL_PASSWORD", "NACOS_MYSQL_HOST"]),
    []
  );
  assert.deepEqual(
    context.missingTemplatePlaceholders("db.pass=hardcoded\nhost={{NACOS_MYSQL_HOST}}", ["NACOS_MYSQL_PASSWORD", "NACOS_MYSQL_HOST"]),
    ["NACOS_MYSQL_PASSWORD"]
  );
});

test("parseSSEChunk parses complete SSE frames and preserves partial remainder", () => {
  const source = extractFunction("parseSSEChunk", "    async function startTaskStream(");
  const context = vm.createContext({});
  vm.runInContext(source, context);
  const events = [];
  const rest = context.parseSSEChunk(
    'event: task\ndata: {"id":"t1","status":"running"}\n\n: keepalive\n\nevent: task\ndata: {"id":"t1","status":"suc',
    payload => events.push(payload)
  );
  assert.deepEqual(events, ['{"id":"t1","status":"running"}']);
  assert.equal(rest, 'event: task\ndata: {"id":"t1","status":"suc');
});

test("inspectExtensionCookieNames distinguishes non-auth cookies from complete auth pairs", () => {
  const source = extractFunction("inspectExtensionCookieNames", "    async function detectExtensionStatus(");
  const context = vm.createContext({Map, Set, Array});
  vm.runInContext(source, context);
  assert.deepEqual(
    JSON.parse(JSON.stringify(context.inspectExtensionCookieNames(["csrftoken", "django_language", "sidebarStatus", "size", "theme", "foo"]))),
    {total: 6, completeCount: 0}
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(context.inspectExtensionCookieNames(["jms_sessionid", "jms_csrftoken", "django_language"]))),
    {total: 3, completeCount: 1}
  );
  assert.deepEqual(
    JSON.parse(JSON.stringify(context.inspectExtensionCookieNames(["sessionid", "csrftoken", "jms_sessionid", "jms_csrftoken"]))),
    {total: 4, completeCount: 2}
  );
});

test("classifyLogLine categorizes error, warn, ok, and info log lines", () => {
  const source = extractFunction("classifyLogLine", "    function renderHighlightedLogs(");
  const context = vm.createContext({});
  vm.runInContext(source, context);
  assert.equal(context.classifyLogLine("[ERROR] failed to start service"), "lv-err");
  assert.equal(context.classifyLogLine("WARNING: port 9092 slow response"), "lv-warn");
  assert.equal(context.classifyLogLine("Service status: active (running)"), "lv-ok");
  assert.equal(context.classifyLogLine("=== STEP 1: preflight ==="), "lv-info");
  assert.equal(context.classifyLogLine("plain output line"), "");
});

test("frontend exposes Kafka lifecycle actions, Consul kafka support, Audit UI, Diff, Recent IPs, and SSE without .cer link", () => {
  assert.ok(!html.includes("aiops-console.cer"), "HTTPS .cer link must remain removed");
  assert.ok(!html.includes("Windows Chrome"), "Windows Chrome wording must be generalized");
  for (const required of [
    'data-action="kafka_config_apply"',
    'data-action="kafka_status"',
    'data-action="kafka_inspect"',
    'data-action="kafka_start"',
    'data-action="kafka_restart"',
    'data-action="kafka_stop"',
    'id="templateDiffBtn"',
    'id="templateDirtyBadge"',
    'id="templatePlaceholdersBar"',
    'id="recentIpGroups"',
    'id="auditRecordsPanel"',
    'id="auditTasksTbody"',
    'id="auditLogTbody"',
    'id="downloadLogsBtn"',
    'id="clearLogFilterBtn"',
    'id="streamStatusBadge"',
    'id="toggleWrapLogsBtn"',
    'id="fullscreenLogsBtn"',
    'id="confirmMeta"',
    'id="confirmRiskBadge"',
    'id="sidebarUserCard"',
    'id="toggleRawAssetBtn"',
    'data-fit-for="kafka"',
    "/api/audit?limit=200",
    "/events`",
    'new Set(["nginx", "zookeeper", "kafka"'
  ]) {
    assert.ok(html.includes(required), `frontend missing ${required}`);
  }
});
