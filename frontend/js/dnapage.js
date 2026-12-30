const ID_PATTERN = /^MV-\d{8}-[0-9A-F]{6}$/;
const pickerBody = document.getElementById("pickerBody");
const pickerNote = document.getElementById("pickerNote");

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // plain text only, never HTML
  return node;
}

async function showDna(id) {
  try {
    const res = await fetch("/api/analysis/" + encodeURIComponent(id));
    if (!res.ok) {
      pickerNote.textContent = "That investigation was not found.";
      return;
    }
    const data = await res.json();
    if (data.kind === "triage" || !data.dna) {
      pickerNote.textContent = "Digital DNA exists only for Windows executable analyses.";
      return;
    }
    document.getElementById("dnaFor").textContent = data.file_name + "  ·  " + id;
    renderDna(data.dna); // defined in dna.js
    document.getElementById("dnaPanel").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    console.error(err);
    pickerNote.textContent = "Could not load that fingerprint.";
  }
}

async function start() {
  try {
    const res = await fetch("/api/history?limit=200");
    const data = await res.json();
    const executables = data.items.filter((i) => i.kind !== "triage");
    pickerNote.textContent = executables.length
      ? executables.length + " saved Windows executable analys" + (executables.length === 1 ? "is" : "es") + ". Click View to see a fingerprint."
      : "No Windows executable analyses are saved yet. Analyze a Windows executable first.";
    executables.forEach((i) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", i.investigation_id));
      tr.appendChild(el("td", "", i.file_name));
      tr.appendChild(el("td", "mono", i.dna_id));
      const cell = el("td", "cell-actions");
      const view = el("button", "link-btn", "View");
      view.type = "button";
      view.addEventListener("click", () => showDna(i.investigation_id));
      cell.appendChild(view);
      tr.appendChild(cell);
      pickerBody.appendChild(tr);
    });

    const wanted = new URLSearchParams(window.location.search).get("id");
    if (wanted && ID_PATTERN.test(wanted)) showDna(wanted);
  } catch (err) {
    console.error(err);
    pickerNote.textContent = "Could not load the saved investigations.";
  }
}

start();