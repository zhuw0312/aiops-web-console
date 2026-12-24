import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const parseStart = html.indexOf("    function parseTargetIps() {");
const parseEnd = html.indexOf("    function buildParams(", parseStart);
const validateStart = html.indexOf("    function validateActionParams(action) {");
const validateEnd = html.indexOf("    function option(", validateStart);

test("Kafka actions require three distinct IPv4 targets", () => {
  assert.ok(html.includes('data-action="kafka_preflight"'));
  const targetIp = {value: "192.0.2.21,192.0.2.22,192.0.2.23"};
  const context = vm.createContext({targetIp});
  vm.runInContext(html.slice(parseStart, parseEnd) + html.slice(validateStart, validateEnd), context);
  for (const action of ["kafka_plan", "kafka_preflight", "kafka_deploy"]) {
    assert.equal(context.validateActionParams(action), "");
    targetIp.value = "192.0.2.21,192.0.2.21,192.0.2.23";
    assert.match(context.validateActionParams(action), /3 台不同的 IPv4/);
    targetIp.value = "192.0.2.21,192.0.2.22,invalid";
    assert.match(context.validateActionParams(action), /3 台不同的 IPv4/);
    targetIp.value = "192.0.2.21,192.0.2.22,192.0.2.23";
  }
});
