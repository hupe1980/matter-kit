// Writes the results of a run into the interop page, between its markers.
//
//   node page.mjs <results.json> <interop.md>

import { readFileSync, writeFileSync } from "node:fs";

const [results, page] = process.argv.slice(2);
const { matter_server, matter_js, network, devices } = JSON.parse(readFileSync(results, "utf8"));
const TITLES = {
  solar: "Solar power",
  battery: "Battery storage",
  "heat-pump": "Heat pump",
  evse: "Charger (EVSE)",
};
const kinds = Object.keys(TITLES);

// In the order the longest list has them, so that a check only one device has keeps its place.
const names = [];
for (const kind of kinds) {
  let at = 0;
  for (const { name } of devices[kind]) {
    const known = names.indexOf(name);
    if (known < 0) names.splice(at++, 0, name);
    else at = known + 1;
  }
}
const cell = (kind, name) => {
  const check = devices[kind].find((check) => check.name === name);
  if (!check) return "—";
  if (!check.passed) return `**failed**: ${check.detail}`;
  return check.detail || "yes";
};
const row = (cells) => `| ${cells.join(" | ")} |`;
const table = [
  `Home Assistant Matter Server ${matter_server}, matter.js ${matter_js}, over ${network}.`,
  "",
  row(["", ...kinds.map((kind) => TITLES[kind])]),
  row(["---", ...kinds.map(() => "---")]),
  ...names.map((name) => row([name, ...kinds.map((kind) => cell(kind, name))])),
].join("\n");

const [OPEN, CLOSE] = ["<!-- matter-server -->\n", "<!-- /matter-server -->"];
const text = readFileSync(page, "utf8");
const [from, to] = [text.indexOf(OPEN), text.indexOf(CLOSE)];
if (from < 0 || to < from) throw new Error(`${page} has no matter-server markers`);
writeFileSync(page, text.slice(0, from + OPEN.length) + `${table}\n` + text.slice(to));
