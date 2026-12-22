"use strict";

const byId = id => document.getElementById(id);
let catalogue = [];
let domain = "";
let signedIn = false;
let bridgeWatch;
const mqttCases = new Set(["FDI-04", "REP-01", "MQTT-08"]);

function lock(message = "") {
  signedIn = false;
  resetDemo();
  pause();
  byId("gate").hidden = false;
  for (const id of ["workspace", "tabs", "logout"]) byId(id).hidden = true;
  byId("login-error").textContent = message;
  byId("password").value = "";
}

async function getJson(path, body) {
  const options = {signal: AbortSignal.timeout(path === "/api/detector-check" ? 10000 : 7000)};
  if (body !== undefined) {
    options.method = "POST";
    options.headers = {"Content-Type": "application/json"};
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  if (response.status === 401 && signedIn && path !== "/api/login") {
    lock("Session expired. Sign in again.");
  }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Console request failed.");
  return data;
}

function showIdentity(identity) {
  bridgeWatch = identity.dashboard;
  byId("bridgewatch").href = bridgeWatch + "/";
  byId("network").textContent = identity.network;
  byId("ip").textContent = identity.ip;
  byId("connection").hidden = true;
}

async function refreshIdentity() {
  if (!signedIn || byId("check").disabled) return;
  byId("check").disabled = true;
  try {
    showIdentity(await getJson("/api/identity"));
  } catch {
    byId("ip").textContent = "Unavailable";
    byId("connection").textContent = "Connection lost. Retrying…";
    byId("connection").hidden = false;
  } finally {
    byId("check").disabled = false;
  }
}

function showDetail(item) {
  byId("detail").hidden = !item;
  if (!item) return;
  for (const button of byId("cases").children) {
    button.setAttribute("aria-pressed", String(button.value === item.id));
  }
  byId("case-id").textContent = item.id;
  byId("case-title").textContent = item.title;
  byId("badge").textContent = item.priority ? "Priority case" : "Additional coverage";
  byId("badge").className = item.status;
  byId("rule-ids").replaceChildren(...item.rules.map(rule => {
    const line = document.createElement("div");
    line.textContent = rule + " → " + item.wazuh[rule].join(", ");
    return line;
  }));
  byId("validate-detector").hidden = !item.detector_check;
  byId("validate-detector").textContent = mqttCases.has(item.id) ? "Run MQTT validation" : "Validate telemetry detector";
  byId("validate-relay").hidden = item.id !== "DNP-01";
  byId("validation-result").textContent = mqttCases.has(item.id)
    ? "Sends an MQTT request to the isolated broker, runs a labeled detector fixture and checks alerts.jsonl."
    : item.detector_check ? "Runs fixed inputs through the telemetry detector and checks alerts.jsonl for a matching event." : "";
  for (const field of ["domain", "evidence", "control"]) byId(field).textContent = item[field];
}

function filterCases() {
  const term = byId("query").value.toLowerCase().trim();
  const items = catalogue.filter(item => (!domain || item.domain === domain)
    && Object.values(item).join(" ").toLowerCase().includes(term));
  byId("heading").textContent = domain || "All scenarios";
  byId("total").textContent = items.length + " of " + catalogue.length;
  byId("no-results").hidden = items.length > 0;
  const list = byId("cases");
  list.replaceChildren();
  list.scrollTop = 0;
  for (const item of items) {
    const button = document.createElement("button");
    const code = document.createElement("code");
    code.textContent = item.id;
    button.value = item.id;
    button.append(code, item.title);
    button.onclick = () => showDetail(item);
    list.append(button);
  }
  showDetail(items[0]);
}

function showDomains() {
  const domains = byId("domains");
  domains.replaceChildren();
  const counts = new Map([["", catalogue.length]]);
  for (const item of catalogue) counts.set(item.domain, (counts.get(item.domain) || 0) + 1);
  for (const [name, count] of counts) {
    const button = document.createElement("button");
    const quantity = document.createElement("span");
    quantity.textContent = count;
    button.append(name || "All scenarios", quantity);
    button.setAttribute("aria-pressed", String(domain === name));
    button.onclick = () => {
      domain = name;
      for (const peer of domains.children) peer.setAttribute("aria-pressed", String(peer === button));
      filterCases();
    };
    domains.append(button);
  }
  filterCases();
}

function showView(view) {
  for (const name of ["catalogue", "experiments", "archive"]) {
    byId(name === "archive" ? "recordings" : name).hidden = name !== view;
    byId(name + "-tab").setAttribute("aria-pressed", String(name === view));
  }
  if (view === "archive") refreshRuns();
  else pause();
}

let demoRun = null;
let demoTimer;

function resetDemo() {
  clearTimeout(demoTimer);
  demoRun = null;
  byId("demo-refresh").hidden = true;
  for (const id of ["demo-local", "demo-manager", "demo-query"]) byId(id).textContent = "";
}

async function checkDemo(run, attempts) {
  clearTimeout(demoTimer);
  const output = byId("demo-manager");
  byId("demo-refresh").hidden = true;
  try {
    const query = new URLSearchParams({case: run.rule, event: run.event_id});
    const result = await getJson("/api/wazuh-demo?" + query);
    if (run !== demoRun) return;
    if (result.proof) {
      const proof = result.proof;
      const label = proof.manager === "100548" ? "Synthetic rule matched" : "General IDS rule only";
      output.textContent = "Wazuh · " + label + " · " + proof.manager + " · Document " + proof.document;
      return;
    }
    output.textContent = "Wazuh · No index confirmation. Reader " + result.status + ".";
    if (attempts > 0 && result.status === "connected") {
      demoTimer = setTimeout(() => checkDemo(run, attempts - 1), 5000);
      return;
    }
  } catch (error) {
    if (run !== demoRun) return;
    output.textContent = error.message;
  }
  byId("demo-refresh").hidden = false;
}

byId("demo-refresh").onclick = () => checkDemo(demoRun, 8);
byId("demo-case").onchange = resetDemo;
byId("demo-send").onclick = async () => {
  resetDemo();
  const select = byId("demo-case");
  byId("demo-send").disabled = select.disabled = true;
  byId("demo-local").textContent = "Waiting for the local alert file…";
  try {
    const run = await getJson("/api/wazuh-demo", {case_id: select.value});
    if (!signedIn) return;
    demoRun = run;
    byId("demo-local").textContent = "Local delivery verified · " + run.rule + " · alert.json";
    byId("demo-query").textContent = 'data.event_id:"' + run.event_id + '"';
    checkDemo(run, 8);
  } catch (error) {
    byId("demo-local").textContent = error.message;
  } finally {
    byId("demo-send").disabled = select.disabled = false;
  }
};

async function openSession() {
  const [identity, referenceCases, demos] = await Promise.all([
    getJson("/api/identity"),
    getJson("/api/catalogue"), getJson("/api/wazuh-demo")
  ]);
  byId("demo-case").replaceChildren(...Object.entries(demos).map(([key, label]) => new Option(label, key)));
  catalogue = referenceCases;
  signedIn = true;
  byId("password").value = "";
  byId("gate").hidden = true;
  for (const id of ["workspace", "tabs", "logout"]) byId(id).hidden = false;
  showIdentity(identity);
  showDomains();
  showView("experiments");
}

byId("login").onsubmit = async event => {
  event.preventDefault();
  byId("signin").disabled = true;
  try {
    await getJson("/api/login", {password: byId("password").value});
    await openSession();
  } catch (error) {
    lock(error.message);
    byId("password").focus();
  } finally {
    byId("signin").disabled = false;
  }
};
byId("logout").onclick = async () => {
  try {
    await getJson("/api/logout", {});
    location.reload();
  } catch {
    lock("Could not confirm sign-out. Close this browser session.");
  }
};
byId("catalogue-tab").onclick = () => showView("catalogue");
byId("archive-tab").onclick = () => showView("archive");
byId("experiments-tab").onclick = () => showView("experiments");
byId("query").oninput = filterCases;
async function validateDetector(button, output, id, visible) {
  button.disabled = true;
  output.textContent = mqttCases.has(id) ? "Sending MQTT validation request…" : "Waiting for detector output in alerts.jsonl…";
  try {
    const result = await getJson("/api/detector-check", {case_id: id});
    if (visible()) {
      const n = result.network;
      const route = n ? n.source_ip + ":" + n.source_port + " → " + n.destination_ip + ":" + n.destination_port + " · " : "";
      output.textContent = result.status === "verified"
        ? route + result.rule + " verified in alerts.jsonl · event " + result.event_id + " · " + result.id
        : "Delivery unconfirmed · " + result.rule + " · " + result.id;
    }
  } catch (error) {
    if (visible()) output.textContent = error.message;
  } finally {
    button.disabled = false;
  }
}
byId("validate-detector").onclick = () => {
  const id = byId("case-id").textContent;
  validateDetector(byId("validate-detector"), byId("validation-result"), id, () => byId("case-id").textContent === id);
};
byId("mqtt-check").onclick = () => {
  const id = byId("mqtt-case").value;
  validateDetector(byId("mqtt-check"), byId("mqtt-result"), id, () => true);
};
byId("mqtt-case").onchange = () => { byId("mqtt-result").textContent = ""; };
byId("clear").onclick = () => {
  byId("query").value = "";
  filterCases();
};
async function validateRelay(button, output, visible) {
  button.disabled = true;
  output.textContent = "Checking the isolated relay’s connection policy…";
  try {
    const result = await getJson("/api/relay-check", {});
    if (!visible()) return;
    const route = result.source_ip + ":" + result.source_port + " → " +
      result.destination_ip + ":" + result.destination_port;
    output.textContent = result.status === "verified"
      ? route + " · " + result.rule + " · event " + result.event_id
      : route + " · Alert delivery unconfirmed";
  } catch (error) {
    if (visible()) output.textContent = error.message;
  } finally {
    button.disabled = false;
  }
}
byId("validate-relay").onclick = () => validateRelay(byId("validate-relay"), byId("validation-result"),
  () => byId("case-id").textContent === "DNP-01");
byId("relay-shortcut").onclick = () => validateRelay(byId("relay-shortcut"), byId("relay-result"), () => true);
byId("check").onclick = refreshIdentity;
setInterval(() => {
  if (!document.hidden) refreshIdentity();
}, 5000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refreshIdentity();
});

// Archived recordings are local playback of timestamped findings.
const seek = byId("seek");
const play = byId("play");
const eventsBody = byId("events");
let recording;
let elapsed = 0;
let previousTime = 0;
let frame = null;
let visibleEvents = -1;
let requestVersion = 0;

function pause() {
  if (frame !== null) cancelAnimationFrame(frame);
  frame = null;
  play.textContent = "Play";
}

function renderPosition() {
  const duration = recording.duration;
  seek.value = elapsed;
  byId("clock").textContent = elapsed.toFixed(1) + " s / " + duration.toFixed(1) + " s";
  const next = recording.events.findIndex(item => item.time > elapsed);
  const count = next === -1 ? recording.events.length : next;
  if (count === visibleEvents) return;
  if (count < visibleEvents) {
    while (eventsBody.rows.length > count) eventsBody.deleteRow(-1);
  } else {
    const rows = document.createDocumentFragment();
    for (const event of recording.events.slice(Math.max(visibleEvents, 0), count)) {
      const row = document.createElement("tr");
      const fields = [event.time.toFixed(3) + " s", event.source, event.rule, event.sensor];
      for (const value of fields) {
        const cell = row.insertCell();
        cell.textContent = value || "—";
      }
      rows.append(row);
    }
    eventsBody.append(rows);
  }
  visibleEvents = count;
  byId("count").textContent = count + " / " + recording.events.length + " events";
  byId("empty").hidden = count > 0;
  byId("empty").textContent = recording.events.length
    ? "Waiting for the first event."
    : "This run has no timestamped findings.";
}

function loadRecording(data) {
  pause();
  recording = data;
  elapsed = 0;
  visibleEvents = -1;
  eventsBody.replaceChildren();
  byId("record").hidden = false;
  byId("timeline-title").textContent = data.scenario || data.id;
  const details = byId("details");
  details.textContent = [data.id, data.status, data.started == null
    ? "" : new Date(data.started * 1000).toLocaleString()].filter(Boolean).join(" · ");
  byId("expected").textContent = "Expected rules · " + (data.expected.join(", ") || "None listed");
  byId("observed").textContent = "Observed in report · "
    + (data.observed.join(", ") || "None listed");
  byId("correlation").textContent = [
    data.correlation,
    data.untimed ? data.untimed + " findings lack timestamps and are omitted from playback." : ""
  ].filter(Boolean).join(" ");
  seek.max = data.duration;
  seek.disabled = data.duration <= 0;
  play.disabled = seek.disabled;
  byId("reset").disabled = seek.disabled;
  renderPosition();
}

function tick(now) {
  const speed = Number(byId("speed").value);
  elapsed = Math.min(recording.duration, elapsed + (now - previousTime) / 1000 * speed);
  previousTime = now;
  renderPosition();
  if (elapsed >= recording.duration) {
    pause();
    play.textContent = "Replay";
    return;
  }
  frame = requestAnimationFrame(tick);
}

function start() {
  if (elapsed >= recording.duration) elapsed = 0;
  renderPosition();
  previousTime = performance.now();
  play.textContent = "Pause";
  frame = requestAnimationFrame(tick);
}

play.addEventListener("click", () => frame === null ? start() : pause());
seek.addEventListener("input", () => {
  pause();
  elapsed = Number(seek.value);
  renderPosition();
});
byId("reset").addEventListener("click", () => {
  pause();
  elapsed = 0;
  renderPosition();
});

const archive = byId("archive");
const load = byId("load");
const archiveStatus = byId("archive-status");

async function refreshRuns() {
  const refresh = byId("refresh");
  refresh.disabled = true;
  load.disabled = true;
  let status;
  try {
    const selected = archive.value;
    const runs = await getJson("/api/runs");
    archive.replaceChildren(...runs.map(run =>
      new Option((run.scenario || "Run") + " · " + run.id, run.id)));
    if (runs.some(run => run.id === selected)) archive.value = selected;
    archive.disabled = runs.length === 0;
    status = runs.length ? runs.length + " recordings available." : "No saved runs found.";
  } catch {
    status = "Could not retrieve recordings.";
  } finally {
    load.disabled = archive.disabled;
    refresh.disabled = false;
    archiveStatus.textContent = status;
  }
}

load.addEventListener("click", async () => {
  const version = ++requestVersion;
  archiveStatus.textContent = "Loading recording…";
  try {
    const data = await getJson("/api/run?id=" + encodeURIComponent(archive.value));
    if (version !== requestVersion) return;
    loadRecording(data);
    archiveStatus.textContent = "Recording loaded.";
  } catch {
    if (version === requestVersion) archiveStatus.textContent = "Could not load the selected recording.";
  }
});

byId("refresh").addEventListener("click", refreshRuns);

openSession().catch(() => {
  if (!signedIn && !byId("password").value) byId("password").focus();
});
