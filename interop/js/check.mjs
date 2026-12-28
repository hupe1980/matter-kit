// Commissions matter-kit's energy devices with Home Assistant's Matter server (matter.js inside)
// and uses them the way an energy manager would: over the server's WebSocket interface, which is
// the one Home Assistant speaks.
//
//   node check.mjs <results.json> <certificates-dir> <kind>=<discriminator> ...
//
// Every device runs through its checks at the same time as the others. Exit status 1 means that
// at least one check failed; the results are written either way.

import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, createWriteStream, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [results, certificates, ...targets] = process.argv.slice(2);
const PASSCODE = 20202021;
const PORT = 5580;
const LOG = process.env.SERVER_LOG ?? join(tmpdir(), "matter-server.log");
const version = (name) =>
  JSON.parse(readFileSync(new URL(`node_modules/${name}/package.json`, import.meta.url))).version;

// --- The server ---------------------------------------------------------------------------------

const server = spawn(
  process.execPath,
  [
    new URL("node_modules/matter-server/dist/esm/MatterServer.js", import.meta.url).pathname,
    "--storage-path", mkdtempSync(join(tmpdir(), "matter-server-")),
    "--port", String(PORT),
    "--listen-address", "127.0.0.1",
    "--certificates-dir", certificates,
    // A development certificate is refused without this, as it should be.
    "--enable-test-net-dcl",
    "--dcl-offline", "--disable-ota", "--disable-dashboard", "--disable-thread-diagnostics",
    ...(process.env.PRIMARY_INTERFACE ? ["--primary-interface", process.env.PRIMARY_INTERFACE] : []),
    "--log-level", process.env.SERVER_LOG_LEVEL ?? "info",
  ],
  { stdio: ["ignore", "pipe", "pipe"] },
);
const log = createWriteStream(LOG);
server.stdout.pipe(log);
server.stderr.pipe(log);
process.on("exit", () => server.kill());

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function connect() {
  for (let attempt = 0; attempt < 60; attempt++) {
    try {
      const socket = new WebSocket(`ws://127.0.0.1:${PORT}/ws`);
      await new Promise((resolve, reject) => {
        socket.onopen = resolve;
        socket.onerror = reject;
      });
      return socket;
    } catch {
      await sleep(500);
    }
  }
  throw new Error("the server did not start");
}

const socket = await connect();
const waiting = new Map();
const listeners = new Set();
let nextId = 0;
socket.onmessage = ({ data }) => {
  const message = JSON.parse(data);
  if (message.event) {
    for (const listener of listeners) listener(message);
    return;
  }
  const request = waiting.get(message.message_id);
  if (!request) return;
  waiting.delete(message.message_id);
  if (message.error_code !== undefined) {
    request.reject(new Error(`${message.error_code}: ${message.details}`));
  } else {
    request.resolve(message.result);
  }
};
const call = (command, args = {}) =>
  new Promise((resolve, reject) => {
    const message_id = String(++nextId);
    waiting.set(message_id, { resolve, reject });
    socket.send(JSON.stringify({ message_id, command, args }));
  });

/// The first server event `matches` accepts, or an error after `seconds`.
const next = (what, seconds, matches) =>
  new Promise((resolve, reject) => {
    const done = (act, value) => {
      clearTimeout(timer);
      listeners.delete(listener);
      act(value);
    };
    const listener = (message) => {
      const found = matches(message);
      if (found !== undefined) done(resolve, found);
    };
    const timer = setTimeout(() => done(reject, new Error(`no ${what} in ${seconds} s`)), seconds * 1000);
    listeners.add(listener);
  });
const attribute = (node, path, seconds, accept = () => true) =>
  next(`report of ${path}`, seconds, ({ event, data }) =>
    event === "attribute_updated" && data[0] === node && data[1] === path && accept(data[2])
      ? data[2]
      : undefined,
  );
const event = (node, endpoint, cluster, id, seconds) =>
  next(`event ${cluster}/${id}`, seconds, ({ event, data }) =>
    event === "node_event" && data.node_id === node && data.endpoint_id === endpoint &&
    data.cluster_id === cluster && data.event_id === id
      ? data
      : undefined,
  );

// --- The checks ---------------------------------------------------------------------------------

const POWER = "3/144/8";
const ESA_STATE = "4/152/2";
const DEM = 152;
const EVSE = 153;
const KINDS = {
  solar: { type: 0x0017, parts: [2, 3, 4], energy: "3/145/2", order: -1_000_000 },
  battery: { type: 0x0018, parts: [2, 3, 4, 5, 6], energy: "3/145/1", order: -2_000_000 },
  "heat-pump": { type: 0x0309, parts: [2, 3, 4], energy: "3/145/1", order: 500_000 },
  evse: { type: 0x050c, parts: [2, 3, 4], energy: "3/145/1", order: 2_000_000 },
};

const same = (actual, expected, what) => {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${what}: ${JSON.stringify(actual)}, not ${JSON.stringify(expected)}`);
  }
};
const seconds = (since) => `${((Date.now() - since) / 1000).toFixed(1)} s`;

async function run(kind, discriminator) {
  const { type, parts, energy, order } = KINDS[kind];
  const checks = [];
  /// Runs one check. What it returns is the detail for the table.
  const check = async (name, body) => {
    const since = Date.now();
    try {
      const detail = await body(since);
      checks.push({ name, passed: true, detail: detail ?? "" });
      return true;
    } catch (error) {
      checks.push({ name, passed: false, detail: error.message });
      return false;
    } finally {
      const { passed, detail } = checks.at(-1);
      console.log(`${passed ? "ok  " : "FAIL"} ${kind.padEnd(9)} ${name}${detail ? ` (${detail})` : ""}`);
    }
  };

  let node;
  const invoke = (endpoint_id, cluster_id, command_name, payload, more = {}) =>
    call("device_command", { node_id: node.node_id, endpoint_id, cluster_id, command_name, payload, ...more });

  const commissioned = await check("Commissioned, attestation verified", async (since) => {
    node = await call("commission_on_network", {
      setup_pin_code: PASSCODE,
      filter_type: 2,
      filter: Number(discriminator),
      discovery_timeout_s: 30,
    });
    return seconds(since);
  });
  if (!commissioned) return checks;
  const id = node.node_id;

  await check("Device type and parts", () => {
    same(node.attributes["1/29/0"].map((t) => t["0"]), [type], "DeviceTypeList");
    same(node.attributes["1/29/3"], parts, "PartsList");
  });
  await check("Every attribute the device lists is read", () => {
    let count = 0;
    for (const [path, list] of Object.entries(node.attributes)) {
      if (!path.endsWith("/65531")) continue;
      for (const attribute of list) {
        const wanted = path.replace("65531", attribute);
        if (!(wanted in node.attributes)) throw new Error(`${wanted} is missing`);
        count++;
      }
    }
    return `${count} attributes`;
  });
  if (kind === "evse") {
    await check("EnableCharging, reported as enabled", async (since) => {
      const reported = attribute(id, "1/153/1", 5, (state) => state === 1);
      reported.catch(() => {});
      await invoke(1, EVSE, "EnableCharging", {
        chargingEnabledUntil: null, minimumChargeCurrent: 6000, maximumChargeCurrent: 10000,
      }, { timed_request_timeout_ms: 5000 });
      const now = (await call("read_attribute", { node_id: id, attribute_path: "1/153/1" }))["1/153/1"];
      same(now, 1, "SupplyState");
      same((await call("read_attribute", { node_id: id, attribute_path: "1/153/7" }))["1/153/7"], 10000, "MaximumChargeCurrent");
      return `within ${seconds(since)}`;
    });
  }
  await check("Power reported as it changes", async () => {
    const first = await attribute(id, POWER, 5);
    const second = await attribute(id, POWER, 5, (power) => power !== first);
    return `${first / 1000} W, then ${second / 1000} W`;
  });
  await check("Energy total reported, and its event", async () => {
    const [total] = await Promise.all([
      attribute(id, energy, 15, (measured) => measured?.["0"] > 0),
      event(id, 3, 145, 0, 15),
    ]);
    return `${total["0"] / 1000} Wh`;
  });
  if (kind === "battery") {
    await check("State of charge", async () => {
      const level = node.attributes["5/47/12"];
      if (!(level > 0 && level <= 200)) throw new Error(`BatPercentRemaining is ${level}`);
      return `${level / 2} %`;
    });
  }
  const adjust = (duration) => invoke(4, DEM, "PowerAdjustRequest", { power: order, duration, cause: 0 });
  await check("Power adjustment: starts, is followed, ends by itself", async () => {
    const started = event(id, 4, DEM, 0, 5);
    const active = attribute(id, ESA_STATE, 5, (state) => state === 3);
    const followed = attribute(id, POWER, 5, (power) => power === order);
    const ended = event(id, 4, DEM, 1, 12);
    const online = attribute(id, ESA_STATE, 12, (state) => state === 1);
    const all = Promise.all([started, active, followed, ended, online]);
    all.catch(() => {});
    await adjust(6);
    const [, , , end] = await all;
    same([end.data.cause, end.data.duration], [0, 6], "PowerAdjustEnd");
    return `${order / 1000} W for 6 s, ${end.data.energyUse / 1000} Wh`;
  });
  await check("Power adjustment: cancelled", async () => {
    await adjust(60);
    await sleep(1000);
    const all = Promise.all([
      event(id, 4, DEM, 1, 5),
      attribute(id, ESA_STATE, 5, (state) => state === 1),
    ]);
    all.catch(() => {});
    await invoke(4, DEM, "CancelPowerAdjustRequest", {});
    const [end] = await all;
    same(end.data.cause, 4, "PowerAdjustEnd");
  });
  await check("Power adjustment outside what the device offers is refused", async () => {
    const refused = await invoke(4, DEM, "PowerAdjustRequest", { power: 99_000_000, duration: 60, cause: 0 })
      .then(() => undefined, (error) => error.message);
    if (!refused) throw new Error("accepted");
    if (!/constraint/i.test(refused)) throw new Error(refused);
  });
  if (kind === "evse") {
    await check("Forecast", async () => {
      const forecast = (await call("read_attribute", { node_id: id, attribute_path: "4/152/6" }))["4/152/6"];
      if (!(forecast?.["7"]?.length === 1)) throw new Error(JSON.stringify(forecast));
    });
    await check("Disable stops the charge", async () => {
      const stopped = attribute(id, POWER, 5, (power) => power === 0);
      stopped.catch(() => {});
      await invoke(1, EVSE, "Disable", {}, { timed_request_timeout_ms: 5000 });
      await stopped;
    });
  }
  await check("Removed from the fabric", async () => {
    await call("remove_node", { node_id: id });
  });
  return checks;
}

// The server deletes each root certificate once it is in its trust store.
while (readdirSync(certificates).some((name) => name.endsWith(".paa.der"))) await sleep(200);
await call("start_listening");
const devices = Object.fromEntries(
  await Promise.all(
    targets.map(async (target) => {
      const [kind, discriminator] = target.split("=");
      return [kind, await run(kind, discriminator)];
    }),
  ),
);
writeFileSync(
  results,
  `${JSON.stringify(
    {
      matter_server: version("matter-server"),
      matter_js: version("@matter/main"),
      network: process.env.NETWORK ?? "the local network",
      devices,
    },
    null,
    2,
  )}\n`,
);
const failed = Object.values(devices).flat().filter((check) => !check.passed).length;
console.log(failed ? `FAIL: ${failed} checks` : "PASS");
process.exit(failed ? 1 : 0);
