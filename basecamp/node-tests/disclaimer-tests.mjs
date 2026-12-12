import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// The approved app disclaimer (build-reports/phase-e-2026-12-11/PUBLISH-RULES.md,
// spec/APP-v1-alpha.md section 7), word for word, in metadata.json's
// description, the view's limits notice and the spec.
const DISCLAIMER = "Not an official Logos app. Demo and research only, test coins only, no guarantees: use at your own risk.";
const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");

test("metadata.json's description opens with the disclaimer", () => {
  const meta = JSON.parse(read("../metadata.json"));
  assert.ok(meta.description.startsWith(DISCLAIMER + " "), meta.description);
});

test("the limits notice opens with the disclaimer, on its own line", () => {
  const qml = read("../src/qml/Main.qml");
  assert.ok(qml.includes(`readonly property string disclaimer: qsTr(${JSON.stringify(DISCLAIMER)})`));
  const limits = qml.slice(qml.indexOf('objectName: "xmrAlpha.limits"'), qml.indexOf('objectName: "xmrAlpha.lezLimits"'));
  assert.match(limits, /closable: false/);
  assert.match(limits, /message: root\.disclaimer \+ "\\n" \+ qsTr\("All five/);
});

test("spec section 7 states the disclaimer", () => {
  const spec = read("../../spec/APP-v1-alpha.md");
  const s7 = spec.slice(spec.indexOf("## 7. Limits shown in the app"), spec.indexOf("## 8. Tests"));
  assert.ok(s7.includes(`"${DISCLAIMER}"`));
});
