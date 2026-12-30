const RISK_BADGE = {
  Low: "b-low",
  Guarded: "b-guard",
  Moderate: "b-mod",
  High: "b-high",
  Critical: "b-crit"
};

function riskCell(row, text, note) {
  const td = document.createElement("td");
  td.textContent = text; // plain text only, never HTML
  if (note) {
    const small = document.createElement("span");
    small.className = "cell-note";
    small.textContent = note;
    td.appendChild(small);
  }
  row.appendChild(td);
}

function renderRisk(r) {
  document.getElementById("riskScore").textContent = r.score;

  const cat = document.getElementById("riskCategory");
  cat.textContent = r.category;
  cat.className = "badge " + (RISK_BADGE[r.category] || "b-low");

  const fill = document.getElementById("riskMeterFill");
  fill.style.width = r.score + "%";
  fill.dataset.level = r.category;

  document.getElementById("riskSummary").textContent = r.summary;
  document.getElementById("riskDisclaimer").textContent = r.disclaimer;

  const body = document.getElementById("riskBody");
  body.replaceChildren();
  r.factors.forEach((f) => {
    const tr = document.createElement("tr");
    riskCell(tr, f.label, f.explanation);
    riskCell(tr, String(f.points));
    riskCell(tr, String(f.max));
    riskCell(tr, f.evidence.length ? f.evidence.join("; ") : "None found");
    body.appendChild(tr);
  });

  document.getElementById("riskPanel").hidden = false;
}