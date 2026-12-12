const $ = (id) => document.getElementById(id);
const LEVELS = ["CRITICAL", "MAJOR", "MEDIUM", "LOW"];
let timeline, severity;

// textContent (never innerHTML): log data is attacker controlled.
function row(values, cls) {
  const tr = document.createElement("tr");
  if (cls) tr.className = cls;
  for (const v of values) {
    const td = document.createElement("td");
    td.textContent = v ?? "-";
    tr.appendChild(td);
  }
  return tr;
}
// Stored in UTC, shown in this computer's local time.
const time = (ts) => new Date(ts).toLocaleTimeString("en-US");
const minuteLabel = (m) => new Date(m + ":00Z").toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" });
const alertRow = (a) => row([time(a.ts), a.rule_id, a.severity, a.title, a.host, a.user, a.src_ip, a.description], a.severity);
function eventRow(e) {
  const tr = row([time(e.ts), e.host, e.source, e.event_type, e.user, e.src_ip, e.message, e.reason]);
  tr.lastChild.dir = "auto"; // Arabic text
  return tr;
}

function prepend(id, tr) {
  const body = $(id);
  body.prepend(tr);
  while (body.children.length > 100) body.lastChild.remove();
}

function initCharts() {
  if (!window.Chart) return; // no internet: tables and cards still work
  Chart.defaults.color = "#94a3b8";
  const opts = { maintainAspectRatio: false, animation: false };
  timeline = new Chart($("timeline"), { type: "line",
    data: { labels: [], datasets: [{ label: "events", data: [], borderColor: "#38bdf8", tension: 0.2 }] },
    options: { ...opts, scales: { y: { beginAtZero: true } } } });
  severity = new Chart($("severity"), { type: "doughnut",
    data: { labels: LEVELS, datasets: [{ data: [0, 0, 0, 0], backgroundColor: ["#ef4444", "#f97316", "#eab308", "#60a5fa"] }] },
    options: opts });
}

async function refreshStats() {
  const s = await (await fetch("/api/stats")).json();
  $("c-events").textContent = s.total_events;
  $("c-alerts").textContent = s.total_alerts;
  LEVELS.forEach((l) => ($("c-" + l).textContent = s.by_severity[l] || 0));
  if (timeline) {
    timeline.data.labels = s.per_minute.map((p) => minuteLabel(p.minute));
    timeline.data.datasets[0].data = s.per_minute.map((p) => p.n);
    timeline.update();
    severity.data.datasets[0].data = LEVELS.map((l) => s.by_severity[l] || 0);
    severity.update();
  }
}

async function loadTables() {
  const [alerts, events] = await Promise.all(
    ["/api/alerts", "/api/events"].map((u) => fetch(u).then((r) => r.json())));
  $("alerts").replaceChildren(...alerts.map(alertRow));
  $("events").replaceChildren(...events.map(eventRow));
}

function connect() {
  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onopen = () => { $("status").textContent = "live"; $("status").className = "on"; loadTables(); refreshStats(); };
  ws.onmessage = (msg) => {
    const { type, data } = JSON.parse(msg.data);
    if (type === "alert") prepend("alerts", alertRow(data));
    else prepend("events", eventRow(data));
  };
  ws.onclose = () => { $("status").textContent = "disconnected"; $("status").className = "off"; setTimeout(connect, 3000); };
}

initCharts();
connect();
loadTables().catch(() => {});
refreshStats().catch(() => {});
setInterval(() => {
  refreshStats().catch(() => {});
  if ($("status").className !== "on") loadTables().catch(() => {}); // fallback without WebSocket
}, 3000);
