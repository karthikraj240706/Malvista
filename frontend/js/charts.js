// Overview page. Every number and chart comes from /api/overview, which counts the saved investigations.
const BAND_COLORS = { Low: "#34d399", Guarded: "#22d3ee", Moderate: "#facc15", High: "#f97316", Critical: "#ef4444" };
const BAND_BADGE = { Low: "b-low", Guarded: "b-guard", Moderate: "b-mod", High: "b-high", Critical: "b-crit" };
const SEVERITY_BADGE = { high: "b-high", medium: "b-mod", low: "b-guard", info: "b-low" };
const ML_LABELS = {
  no_model: "Not trained (unavailable)",
  no_card: "Model file found without a model card (not used)",
  no_extractor: "Model installed, feature extractor not connected",
  ready: "Ready"
};

const chartsAvailable = typeof Chart !== "undefined";
const charts = {};
if (chartsAvailable) {
  Chart.defaults.color = "#94a3b8";
  Chart.defaults.font.family = '"Segoe UI", system-ui, sans-serif';
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // plain text only, never HTML
  return node;
}

function setText(id, text) {
  document.getElementById(id).textContent = text;
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + " bytes";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(1) + " MB";
}

function barConfig(labels, values, colors, horizontal) {
  return {
    type: "bar",
    data: { labels, datasets: [{ label: "Files", data: values, backgroundColor: colors, borderRadius: 6 }] },
    options: {
      indexAxis: horizontal ? "y" : "x",
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { beginAtZero: true, grid: { color: horizontal ? "#1f2a3d" : "transparent" }, ticks: { precision: 0 } },
        y: { beginAtZero: true, grid: { color: horizontal ? "transparent" : "#1f2a3d" }, ticks: { precision: 0 } }
      }
    }
  };
}

function drawChart(key, canvasId, config) {
  if (!chartsAvailable) return;
  if (charts[key]) charts[key].destroy();
  charts[key] = new Chart(document.getElementById(canvasId), config);
}

function renderCharts(o) {
  document.getElementById("chartNote").hidden = chartsAvailable;

  drawChart("risk", "riskChart", barConfig(
    o.risk_distribution.map((b) => b.band),
    o.risk_distribution.map((b) => b.count),
    o.risk_distribution.map((b) => BAND_COLORS[b.band]),
    false
  ));
  drawChart("activity", "activityChart", barConfig(
    o.activity.map((d) => d.date.slice(5)),
    o.activity.map((d) => d.count),
    "#22d3ee",
    false
  ));

  setText("indicatorNote",
    "How many analyses each indicator appeared in, among the " + o.indicator_sample +
    " most recent. An indicator alone is not proof of malware.");
  const has = o.indicators.length > 0;
  document.getElementById("indicatorBox").hidden = !has;
  document.getElementById("indicatorEmpty").hidden = has;
  if (has) {
    drawChart("indicators", "indicatorChart", barConfig(
      o.indicators.map((i) => i.label),
      o.indicators.map((i) => i.files),
      "#22d3ee",
      true
    ));
  }
}

function renderTypes(o) {
  const body = document.getElementById("typesBody");
  body.replaceChildren();
  const total = o.file_types.reduce((sum, t) => sum + t.count, 0) || 1;
  o.file_types.forEach((t) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", t.label));
    tr.appendChild(el("td", "", String(t.count)));
    tr.appendChild(el("td", "", Math.round((t.count / total) * 100) + "%"));
    body.appendChild(tr);
  });
}

function renderYara(o) {
  const list = document.getElementById("yaraList");
  list.replaceChildren();
  document.getElementById("yaraEmpty").hidden = o.yara.length > 0;
  o.yara.forEach((y) => {
    const li = el("li");
    const head = el("div");
    head.appendChild(el("span", "yara-name", y.rule + " "));
    head.appendChild(el("span", "badge " + (SEVERITY_BADGE[y.severity] || "b-low"), y.severity));
    li.appendChild(head);
    li.appendChild(el("span", "muted", y.file_name + "  ·  " + y.created_at));
    list.appendChild(li);
  });
}

function renderRecent(o) {
  const body = document.getElementById("recentBody");
  body.replaceChildren();
  o.recent.forEach((i) => {
    const isTriage = i.kind === "triage";
    const tr = el("tr");
    tr.appendChild(el("td", "mono", i.investigation_id));
    tr.appendChild(el("td", "", i.created_at));
    const file = el("td", "", i.file_name);
    if (isTriage) {
      file.appendChild(document.createTextNode(" "));
      file.appendChild(el("span", "tag", "triage"));
    }
    tr.appendChild(file);
    const risk = el("td");
    risk.appendChild(el("span", "badge " + (BAND_BADGE[i.risk_category] || "b-low"), i.risk_score + " " + i.risk_category));
    tr.appendChild(risk);
    const actions = el("td", "cell-actions");
    const open = el("a", "link-btn", "Open");
    open.href = (isTriage ? "triage.html?id=" : "analysis.html?id=") + encodeURIComponent(i.investigation_id);
    actions.appendChild(open);
    if (!isTriage) {
      const ask = el("a", "link-btn", "Ask");
      ask.href = "investigator.html?id=" + encodeURIComponent(i.investigation_id);
      actions.appendChild(ask);
    }
    tr.appendChild(actions);
    body.appendChild(tr);
  });
}

function renderSystem(s) {
  const list = document.getElementById("systemList");
  list.replaceChildren();
  const add = (label, value, className) => list.append(el("dt", "", label), el("dd", className || "", value));
  add("Application", "MALVISTA v" + s.version);
  add("Maximum upload size", s.max_upload_mb + " MB");
  add("YARA rules", s.yara_rules + " rule" + (s.yara_rules === 1 ? "" : "s") + " in " + s.yara_rule_files + " file" + (s.yara_rule_files === 1 ? "" : "s"));
  add("ML classifier", ML_LABELS[s.ml_state] || s.ml_state);
  add("Database size", formatBytes(s.database_bytes));
  add(
    "Uploads waiting",
    s.pending_uploads === 0
      ? "0 (every uploaded file is deleted after analysis)"
      : s.pending_uploads + " file(s) are still in the upload folder. This can happen if the server stopped mid-analysis.",
    s.pending_uploads === 0 ? "" : "sys-warn"
  );
}

function render(o) {
  const t = o.totals;
  setText("cTotal", t.all.toLocaleString());
  setText("cTotalNote", t.latest_at ? "Latest: " + t.latest_at : "Nothing analyzed yet");
  setText("cExe", t.executables.toLocaleString());
  setText("cTriage", t.triage.toLocaleString());
  setText("cReview", t.needs_review.toLocaleString());
  setText("cAverage", t.average_score === null ? "-" : String(t.average_score));
  setText("updated", "Updated " + o.generated_at);

  const empty = t.all === 0;
  document.getElementById("emptyPanel").hidden = !empty;
  ["chartsRow", "indicatorsPanel", "typesRow", "recentPanel"].forEach((id) => {
    document.getElementById(id).hidden = empty;
  });
  if (!empty) {
    renderCharts(o);
    renderTypes(o);
    renderYara(o);
    renderRecent(o);
  }
  renderSystem(o.system);
}

async function load() {
  const message = document.getElementById("message");
  try {
    const res = await fetch("/api/overview");
    if (!res.ok) throw new Error("The overview request failed.");
    render(await res.json());
    message.textContent = "";
    message.className = "message";
  } catch (err) {
    console.error(err);
    message.textContent = "Could not load the overview. Check that the server is running.";
    message.className = "message error";
  }
}

document.getElementById("refreshBtn").addEventListener("click", load);
load();