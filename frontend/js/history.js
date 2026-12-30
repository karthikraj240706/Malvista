const BADGE = { Low: "b-low", Guarded: "b-guard", Moderate: "b-mod", High: "b-high", Critical: "b-crit" };

const body = document.getElementById("historyBody");
const emptyNote = document.getElementById("historyEmpty");
const count = document.getElementById("historyCount");
const search = document.getElementById("historySearch");
const message = document.getElementById("message");

let items = [];

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // plain text only, never HTML
  return node;
}

function showMessage(text, kind) {
  message.textContent = text;
  message.className = "message " + (kind || "");
}

function draw() {
  const q = search.value.trim().toLowerCase();
  const rows = items.filter((i) =>
    q === "" || [i.investigation_id, i.file_name, i.sha256, i.dna_id, i.kind].join(" ").toLowerCase().includes(q)
  );

  body.replaceChildren();
  count.textContent = items.length + " saved investigation" + (items.length === 1 ? "" : "s");
  if (items.length === 0) {
    emptyNote.textContent = "No analyses saved yet. Analyze a file on the Analyze File page and it will appear here.";
  } else if (rows.length === 0) {
    emptyNote.textContent = "No saved investigation matches your search.";
  } else {
    emptyNote.textContent = "";
  }

  rows.forEach((i) => {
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

    tr.appendChild(el("td", "mono", i.dna_id));
    tr.appendChild(el("td", "mono", i.sha256.slice(0, 16) + "…"));

    const actions = el("td", "cell-actions");
    const open = el("a", "link-btn", "Open");
    open.href = (isTriage ? "triage.html?id=" : "analysis.html?id=") + encodeURIComponent(i.investigation_id);
    actions.appendChild(open);
    if (!isTriage) {
      const ask = el("a", "link-btn", "Ask");
      ask.href = "investigator.html?id=" + encodeURIComponent(i.investigation_id);
      actions.appendChild(ask);
    }
    const del = el("button", "link-btn danger", "Delete");
    del.type = "button";
    del.addEventListener("click", () => remove(i.investigation_id));
    actions.appendChild(del);
    tr.appendChild(actions);

    body.appendChild(tr);
  });
}

async function remove(id) {
  if (!window.confirm("Delete investigation " + id + " from the history? This cannot be undone.")) return;
  try {
    const res = await fetch("/api/analysis/" + encodeURIComponent(id), { method: "DELETE" });
    if (!res.ok) {
      showMessage("Could not delete that investigation.", "error");
      return;
    }
    items = items.filter((i) => i.investigation_id !== id);
    draw();
    showMessage("Deleted " + id + ".", "ok");
  } catch (err) {
    console.error(err);
    showMessage("Could not reach the server.", "error");
  }
}

async function loadHistory() {
  try {
    const res = await fetch("/api/history?limit=200");
    const data = await res.json();
    items = data.items;
    draw();
  } catch (err) {
    console.error(err);
    showMessage("Could not load the history.", "error");
  }
}

search.addEventListener("input", draw);
loadHistory();