const BADGE = { Low: "b-low", Guarded: "b-guard", Moderate: "b-mod", High: "b-high", Critical: "b-crit" };

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // plain text only, never HTML
  return node;
}

async function load() {
  const body = document.getElementById("reportBody");
  const empty = document.getElementById("reportEmpty");
  const count = document.getElementById("reportCount");
  const message = document.getElementById("message");
  try {
    const res = await fetch("/api/history?limit=200");
    const data = await res.json();
    count.textContent = data.items.length + " saved investigation" + (data.items.length === 1 ? "" : "s");
    empty.textContent = data.items.length === 0 ? "No analyses are saved yet. Analyze a file first." : "";

    data.items.forEach((i) => {
      const isTriage = i.kind === "triage";
      const tr = el("tr");
      tr.appendChild(el("td", "mono", i.investigation_id));
      tr.appendChild(el("td", "", i.created_at));

      const fileCell = el("td", "", i.file_name);
      if (isTriage) {
        fileCell.appendChild(document.createTextNode(" "));
        fileCell.appendChild(el("span", "tag", "triage"));
      }
      tr.appendChild(fileCell);

      const risk = el("td");
      risk.appendChild(el("span", "badge " + (BADGE[i.risk_category] || "b-low"), i.risk_score + " " + i.risk_category));
      tr.appendChild(risk);

      const actions = el("td", "cell-actions");
      if (isTriage) {
        actions.appendChild(el("span", "muted", "Executable analyses only"));
      } else {
        const base = "/api/report/" + encodeURIComponent(i.investigation_id);
        const view = el("a", "link-btn", "View PDF");
        view.href = base;
        view.target = "_blank";
        view.rel = "noopener";
        const download = el("a", "link-btn", "Download");
        download.href = base + "?download=1";
        actions.append(view, download);
      }
      tr.appendChild(actions);

      body.appendChild(tr);
    });
  } catch (err) {
    console.error(err);
    message.textContent = "Could not load the saved investigations.";
    message.className = "message error";
  }
}

load();