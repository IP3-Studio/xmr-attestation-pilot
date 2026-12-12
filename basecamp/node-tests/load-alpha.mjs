import { readFileSync } from "node:fs";
import vm from "node:vm";

// The exact helper file the QML imports (src/qml/alpha.js), evaluated in a
// plain JS realm, so these tests need neither Qt nor Basecamp. Every top-level
// function and var is exported. Not a test file itself.
const source = readFileSync(new URL("../src/qml/alpha.js", import.meta.url), "utf8")
  .replace(/^\.pragma library\s*/, "");
const names = [...source.matchAll(/^(?:function|var)\s+([A-Za-z_$][\w$]*)/gm)].map((m) => m[1]);
const context = vm.createContext({});
vm.runInContext(`${source}\n;this.alpha = { ${names.join(", ")} };`, context, { filename: "alpha.js" });

export const alpha = context.alpha;
export const plain = (v) => JSON.parse(JSON.stringify(v));
