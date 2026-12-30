const MAX_MB = 20;
const ALLOWED = [".exe", ".dll", ".sys", ".scr", ".bin"];

const chosen = { a: null, b: null };
const compareBtn = document.getElementById("compareBtn");
const message = document.getElementById("message");
const panels = ["scorePanel", "filesPanel", "familiesPanel", "gridPanel"].map((id) => document.getElementById(id));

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

function problemWith(file) {
  const dot = file.name.lastIndexOf(".");
  const ext = dot >= 0 ? file.name.slice(dot).toLowerCase() : "";
  if (!ALLOWED.includes(ext)) return "Unsupported file type. Allowed: " + ALLOWED.join(", ");
  if (file.size > MAX_MB * 1024 * 1024) return "File too large. Maximum is " + MAX_MB + " MB.";
  return "";
}

function wirePicker(side) {
  const input = document.getElementById("file" + side.toUpperCase());
  const label = document.getElementById("label" + side.toUpperCase());
  input.addEventListener("change", () => {
    chosen[side] = null;
    panels.forEach((p) => { p.hidden = true; });
    const file = input.files[0];
    if (!file) {
      label.textContent = "No file selected";
    } else {
      const problem = problemWith(file);
      if (problem) {
        label.textContent = "No file selected";
        input.value = "";
        showMessage(problem, "error");
      } else {
        chosen[side] = file;
        label.textContent = file.name + " (" + (file.size / 1024).toFixed(1) + " KB)";
        showMessage("", "");
      }
    }
    compareBtn.disabled = !(chosen.a && chosen.b);
  });
}
wirePicker("a");
wirePicker("b");

function pct(value) {
  return value === null ? "n/a" : value.toFixed(1) + "%";
}

function clip(text, limit) {
  return text.length > limit ? text.slice(0, limit - 1) + "…" : text;
}

function renderScore(sim) {
  document.getElementById("scoreValue").textContent = sim.overall.toFixed(1) + "%";
  document.getElementById("scoreLabel").textContent = sim.interpretation;
  document.getElementById("simMeterFill").style.width = sim.overall + "%";
  document.getElementById("scoreSummary").textContent = sim.summary;
  document.getElementById("scoreSame").textContent = sim.same_dna
    ? "The two Digital DNA fingerprints are identical under these settings. That means the extracted feature sets are identical, not necessarily that the files are byte-for-byte the same."
    : "";
  document.getElementById("scoreMethod").textContent = sim.method_note;
  document.getElementById("scoreCaveat").textContent = sim.caveat;
}

function renderFiles(a, b) {
  const wrap = document.getElementById("fileCards");
  wrap.replaceChildren();
  [["Sample A", a], ["Sample B", b]].forEach(([title, f]) => {
    const card = el("div", "file-card");
    card.appendChild(el("h4", "sub-h", title));
    const dl = el("dl", "result-list");
    [
      ["File name", f.file_name],
      ["Size", f.size_bytes.toLocaleString() + " bytes"],
      ["SHA-256", f.sha256],
      ["MD5", f.md5],
      ["Risk score", f.risk.score + " / 100 (" + f.risk.category + ")"],
      ["Digital DNA", f.dna.id]
    ].forEach(([k, v]) => {
      dl.append(el("dt", "", k), el("dd", "", String(v)));
    });
    card.appendChild(dl);
    wrap.appendChild(card);
  });
}

function more(total, shown) {
  return total > shown ? "  (+" + (total - shown) + " more)" : "";
}

function renderFamilies(families) {
  const body = document.getElementById("famBody");
  const details = document.getElementById("famDetails");
  body.replaceChildren();
  details.replaceChildren();

  families.forEach((f) => {
    const tr = el("tr");
    [
      f.label,
      f.method,
      pct(f.similarity),
      f.similarity === null ? "excluded" : f.weight_share.toFixed(1) + "%",
      f.contribution.toFixed(1) + " pts",
      f.shared_count === null ? "n/a" : f.shared_count + " / " + f.only_a_count + " / " + f.only_b_count
    ].forEach((text) => tr.appendChild(el("td", "", text)));
    body.appendChild(tr);

    const card = el("details", "fam-card");
    card.appendChild(el("summary", "", f.label + " — " + pct(f.similarity)));
    const inner = el("div", "fam-body");
    const line = (label, text) => {
      const p = el("p", "detail-line");
      p.appendChild(el("span", "detail-label", label));
      p.appendChild(document.createTextNode(text));
      inner.appendChild(p);
    };

    if (f.similarity === null) {
      line("Note:", "Neither file has features in this family, so it is left out and the other weights are rescaled.");
    }
    if (f.key === "entropy") {
      line("Method:", "Cosine similarity of the two histograms (number of sections in each entropy band, 0 to 8).");
      line("Sample A:", f.histogram_a.join(", "));
      line("Sample B:", f.histogram_b.join(", "));
    } else {
      line("Method:", "Jaccard similarity = shared features divided by all distinct features.");
      const show = (list) => (list.length ? list.map((s) => clip(s, 90)).join("  |  ") : "none");
      line("Shared (" + f.shared_count + "):", show(f.shared_examples) + more(f.shared_count, f.shared_examples.length));
      line("Only in A (" + f.only_a_count + "):", show(f.only_a_examples) + more(f.only_a_count, f.only_a_examples.length));
      line("Only in B (" + f.only_b_count + "):", show(f.only_b_examples) + more(f.only_b_count, f.only_b_examples.length));
    }
    card.appendChild(inner);
    details.appendChild(card);
  });
}

function drawGrid(containerId, titleId, title, dna) {
  document.getElementById(titleId).textContent = title + ": " + dna.id;
  const grid = document.getElementById(containerId);
  grid.replaceChildren();
  dna.rows.forEach((row) => {
    const wrap = el("div", "dna-row");
    wrap.appendChild(el("div", "dna-label", row.label + " (" + row.token_count + ")"));
    const cells = el("div", "dna-cells");
    cells.style.gridTemplateColumns = "repeat(" + row.cells.length + ", 1fr)";
    row.cells.forEach((level, i) => {
      const cell = el("span", "dna-cell");
      cell.dataset.level = String(level);
      cell.title = "Cell " + (i + 1) + ", level " + level;
      cells.appendChild(cell);
    });
    wrap.appendChild(cells);
    grid.appendChild(wrap);
  });
}

compareBtn.addEventListener("click", async () => {
  if (!chosen.a || !chosen.b) return;
  compareBtn.disabled = true;
  panels.forEach((p) => { p.hidden = true; });
  showMessage("Uploading and comparing…", "");

  const form = new FormData();
  form.append("file_a", chosen.a);
  form.append("file_b", chosen.b);

  try {
    const res = await fetch("/api/compare", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) {
      showMessage(typeof data.detail === "string" ? data.detail : "Comparison failed.", "error");
      return;
    }
    renderScore(data.similarity);
    renderFiles(data.a, data.b);
    renderFamilies(data.similarity.families);
    drawGrid("gridA", "gridTitleA", "Sample A", data.a.dna);
    drawGrid("gridB", "gridTitleB", "Sample B", data.b.dna);
    panels.forEach((p) => { p.hidden = false; });
    showMessage("Done. Neither file was executed.", "ok");
  } catch (err) {
    console.error(err);
    showMessage("Something went wrong. Press F12 and open Console to see why.", "error");
  } finally {
    compareBtn.disabled = !(chosen.a && chosen.b);
  }
});