import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const script = html.match(/<script>([\s\S]*)<\/script>/)[1];

test("audit panel offers stop for running tasks and retry for failed deployments", () => {
  new vm.Script(script, {filename: "web/index.html"});
  assert.ok(html.includes('<button id="stopTaskBtn"'));
  assert.ok(html.includes('<button id="retryTaskBtn"'));
  assert.ok(!html.includes("zkRetryBtn"));
  assert.ok(script.includes('runningTask = task.status === "queued" || task.status === "running" ? task : null'));
  assert.ok(script.includes("retry_task_id:source.id"));
  assert.ok(script.includes("/stop`"));
  assert.ok(script.includes('task.action === "nginx_install_only" || task.action.endsWith("_deploy")'));
});
