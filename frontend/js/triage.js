const MAX_MB = 20;
const PE_EXTENSIONS = [".exe", ".dll", ".sys", ".scr", ".bin"];
const ID_PATTERN = /^MV-\d{8}-[0-9A-F]{6}$/;
const BAND_BADGE = { Low: "b-low", Guarded: "b-guard", Moderate: "b-mod", High: "b-high", Critical: "b-crit" };
const FLAG_BADGE = {
  "path traversal": "b-crit",
  "executable or script": "b-high",
  "double extension": "b-high",
  "macro project": "b-high",
  "password-protected": "b-mod",
  "nested archive": "b-guard",
  "extreme compression ratio": "b-high"
};

const dropZone = document.getElementById("dropZone");
const fileInput = document.getElementById("fileInput");
const fileLabel = document.getElementById("fileLabel");
const analyzeBtn = document.getElementById("analyzeBtn");
const message = document.getElementById("message");
const panelIds = ["detectPanel", "riskPanel", "findingsPanel", "factsPanel", "stringsPanel", "notesPanel"];

let selectedFile = null;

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

function hidePanels() {
  panelIds.forEach((id) => { document.getElementById(id).hidden = true; });
}

function chooseFile(file) {
  selectedFile = null;
  analyzeBtn.disabled = true;
  hidePanels();
  window.history.replaceState(null, "", window.location.pathname); // forget any saved-investigation ID
  if (file.size === 0) {
    fileLabel.textContent = "No file selected";
    showMessage("The file is empty.", "error");
    return;
  }
  if (file.size > MAX_MB * 1024 * 1024) {
    fileLabel.textContent = "No file selected";
    showMessage("File too large. Maximum is " + MAX_MB + " MB.", "error");
    return;
  }
  selectedFile = file;
  fileLabel.textContent = file.name + " (" + (file.size / 1024).toFixed(1) + " KB)";
  analyzeBtn.disabled = false;
  showMessage("", "");
}

dropZone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => {
  if (fileInput.files.length) chooseFile(fileInput.files[0]);
});
dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("drag");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("drag");
  if (e.dataTransfer.files.length) chooseFile(e.dataTransfer.files[0]);
});

async function looksLikeWindowsProgram(file) {
  const dot = file.name.lastIndexOf(".");
  const ext = dot >= 0 ? file.name.slice(dot).toLowerCase() : "";
  if (!PE_EXTENSIONS.includes(ext)) return false;
  const head = new Uint8Array(await file.slice(0, 2).arrayBuffer());
  return head[0] === 0x4d && head[1] === 0x5a; // the letters "MZ"
}

function addRow(list, label, value) {
  list.append(el("dt", "", label), el("dd", "", String(value)));
}

function renderDetection(d) {
  const list = document.getElementById("detectList");
  list.replaceChildren();
  addRow(list, "Investigation ID", d.investigation_id ? d.investigation_id + " (saved to Analysis History)" : "Not saved (storage problem)");
  if (d.created_at) addRow(list, "Analyzed at", d.created_at);
  addRow(list, "Detected from content", d.detected.label);
  const match = d.detected.extension_matches;
  addRow(list, "File name extension", d.detected.extension + (match === true ? " (matches the content)" : match === false ? " (DOES NOT match the content)" : " (not checked for this type)"));
  addRow(list, "File name", d.file_name);
  addRow(list, "Size", d.size_bytes.toLocaleString() + " bytes");
  addRow(list, "SHA-256", d.sha256);
  addRow(list, "MD5", d.md5);
  addRow(list, "Entropy", d.file_entropy + " / 8");
  addRow(list, "Checks performed", d.deep_analysis ? "Format-specific checks plus the general checks" : "General checks only (type, entropy, hashes, strings)");
  document.getElementById("detectPanel").hidden = false;
}

function renderRisk(r) {
  document.getElementById("tScore").textContent = r.score;
  const band = document.getElementById("tBand");
  band.textContent = r.category;
  band.className = "badge " + (BAND_BADGE[r.category] || "b-low");
  const fill = document.getElementById("tMeter");
  fill.style.width = r.score + "%";
  fill.dataset.level = r.category;
  document.getElementById("tSummary").textContent = r.summary;
  document.getElementById("tDisclaimer").textContent = r.disclaimer;

  const body = document.getElementById("tBody");
  body.replaceChildren();
  r.factors.forEach((f) => {
    const tr = el("tr");
    tr.appendChild(el("td", "", f.label));
    tr.appendChild(el("td", "", String(f.points)));
    tr.appendChild(el("td", "", String(f.max)));
    tr.appendChild(el("td", "", f.evidence.length ? f.evidence.join("; ") : "None found"));
    body.appendChild(tr);
  });
  document.getElementById("riskPanel").hidden = false;
}

function badgeFor(item) {
  if (item.status === "concern") {
    const cls = item.points >= 15 ? "b-high" : item.points >= 8 ? "b-mod" : "b-guard";
    return [cls, "Triggered +" + item.points];
  }
  if (item.status === "clear") return ["b-low", "Checked, nothing found"];
  if (item.status === "result") return ["b-guard", "Result"];
  return ["b-none", "Good to know"];
}

function itemsFor(data) {
  if (data.assessment && data.assessment.length) return data.assessment;
  // Older saved results without an assessment: show whatever findings they have.
  return (data.findings || []).map((f) => ({
    status: "concern", area: f.group, title: f.label, evidence: f.evidence, points: f.points, explanation: f.explanation
  }));
}

function renderAssessment(data) {
  const list = document.getElementById("findingsList");
  list.replaceChildren();
  const items = itemsFor(data);

  const count = (status) => items.filter((i) => i.status === status).length;
  document.getElementById("findingsSummary").textContent =
    count("concern") + " triggered, " + count("clear") + " checked and found clear, " + count("info") + " notable fact" + (count("info") === 1 ? "" : "s") + ".";

  items.forEach((item) => {
    const card = el("div", "finding " + item.status);
    const head = el("div", "finding-head");
    head.appendChild(el("span", "", item.title));
    const [cls, label] = badgeFor(item);
    head.appendChild(el("span", "badge " + cls, label));
    if (item.area) head.appendChild(el("span", "finding-group", item.area));
    card.appendChild(head);
    if (item.evidence && item.evidence.length) {
      const ul = el("ul", "finding-evidence");
      item.evidence.forEach((line) => ul.appendChild(el("li", "", line)));
      card.appendChild(ul);
    }
    if (item.explanation) card.appendChild(el("p", "finding-why", item.explanation));
    list.appendChild(card);
  });
  document.getElementById("findingsPanel").hidden = false;
}

function simpleTable(headers, rows) {
  const table = el("table", "table");
  const thead = el("thead");
  const headRow = el("tr");
  headers.forEach((h) => headRow.appendChild(el("th", "", h)));
  thead.appendChild(headRow);
  const tbody = el("tbody");
  rows.forEach((cells) => {
    const tr = el("tr");
    cells.forEach((cell) => {
      if (cell instanceof Node) {
        const td = el("td");
        td.appendChild(cell);
        tr.appendChild(td);
      } else {
        tr.appendChild(el("td", "", String(cell)));
      }
    });
    tbody.appendChild(tr);
  });
  table.append(thead, tbody);
  return table;
}

function listOrNone(items) {
  return items && items.length ? items.join("  |  ") : "none";
}

function renderFacts(d) {
  const body = document.getElementById("factsBody");
  body.replaceChildren();
  const f = d.facts;
  const type = d.detected.type;
  const title = document.getElementById("factsTitle");

  if (!d.deep_analysis || !f || Object.keys(f).length === 0) {
    document.getElementById("factsPanel").hidden = true;
    return;
  }

  if (type === "pdf") {
    title.textContent = "PDF details";
    const dl = el("dl", "result-list");
    addRow(dl, "PDF version", f.version);
    addRow(dl, "Objects", f.objects);
    addRow(dl, "End-of-file markers", f.eof_markers);
    addRow(dl, "Streams found / decompressed", f.streams_found + " / " + f.streams_decompressed);
    addRow(dl, "Script functions seen", Object.keys(f.script_functions).length ? Object.entries(f.script_functions).map(([k, v]) => k + " x " + v).join(", ") : "none");
    addRow(dl, "Names written with hex escapes", listOrNone(f.obfuscated_names));
    body.appendChild(dl);
    body.appendChild(el("h4", "sub-h", "Keyword counts"));
    const rows = Object.entries(f.counts).sort().map(([k, v]) => ["/" + k, v]);
    body.appendChild(simpleTable(["PDF keyword", "Times seen"], rows.length ? rows : [["none of the tracked keywords", 0]]));
  } else if (type === "html") {
    title.textContent = "HTML details";
    const dl = el("dl", "result-list");
    addRow(dl, "Script tags", f.script_tags);
    addRow(dl, "Inline script size", f.inline_script_chars.toLocaleString() + " characters");
    addRow(dl, "External scripts", listOrNone(f.external_scripts));
    addRow(dl, "Iframes (hidden)", f.iframes + " (" + f.hidden_iframes + ")");
    addRow(dl, "Password field", f.password_fields ? "yes" : "no");
    addRow(dl, "Form actions", listOrNone(f.form_actions));
    addRow(dl, "Automatic redirects", listOrNone(f.redirects));
    addRow(dl, "Web addresses found", listOrNone(f.urls));
    body.appendChild(dl);
  } else if (type === "zip") {
    title.textContent = "Archive index (nothing was extracted)";
    const dl = el("dl", "result-list");
    addRow(dl, "Looks like", f.container_hint);
    addRow(dl, "Entries", f.entry_count.toLocaleString());
    addRow(dl, "Total when extracted", f.total_uncompressed.toLocaleString() + " bytes");
    body.appendChild(dl);
    const rows = f.listed.map((e) => {
      const flags = el("span");
      e.flags.forEach((flag) => {
        flags.appendChild(el("span", "badge " + (FLAG_BADGE[flag] || "b-guard"), flag));
        flags.appendChild(document.createTextNode(" "));
      });
      if (e.flags.length === 0) flags.textContent = "none";
      return [e.name, e.size.toLocaleString(), e.packed.toLocaleString(), e.ratio + "x", flags];
    });
    body.appendChild(simpleTable(["Entry", "Size", "Packed", "Ratio", "Flags"], rows));
    if (f.listed_truncated) body.appendChild(el("p", "muted", "Only the first " + f.listed.length + " entries are listed."));
  }
  document.getElementById("factsPanel").hidden = false;
}

function renderStrings(s) {
  document.getElementById("stringsSummary").textContent =
    s.unique.toLocaleString() + " unique strings found (" + s.total_found.toLocaleString() + " in total). Flags are leads, not verdicts. For formats like PDF, most strings are the file's own internal structure.";
  const chips = document.getElementById("stringCounts");
  chips.replaceChildren();
  Object.entries(s.category_counts).forEach(([name, count]) => {
    if (!count) return;
    chips.appendChild(el("span", "badge b-guard", name + ": " + count));
    chips.appendChild(document.createTextNode(" "));
  });
  const list = document.getElementById("stringList");
  list.replaceChildren();
  s.items.slice(0, 100).forEach((item) => {
    const li = el("li", "string-item");
    li.appendChild(el("span", "string-text", item.value));
    li.appendChild(el("span", "tag", item.encoding));
    item.categories.forEach((c) => li.appendChild(el("span", "tag tag-flag", c)));
    list.appendChild(li);
  });
  document.getElementById("stringsPanel").hidden = false;
}

function renderNotes(d) {
  const notes = document.getElementById("notesList");
  const limits = document.getElementById("limitsList");
  notes.replaceChildren();
  limits.replaceChildren();
  d.notes.forEach((n) => notes.appendChild(el("li", "", "Note: " + n)));
  d.limitations.forEach((l) => limits.appendChild(el("li", "", l)));
  document.getElementById("notesPanel").hidden = false;
}

function showResult(data) {
  renderDetection(data);
  renderRisk(data.risk);
  renderAssessment(data);
  renderFacts(data);
  renderStrings(data.strings);
  renderNotes(data);
}

analyzeBtn.addEventListener("click", async () => {
  if (!selectedFile) return;
  analyzeBtn.disabled = true;
  hidePanels();
  showMessage("Checking the file…", "");

  try {
    // Windows programs get the full analysis and are saved to the history.
    if (await looksLikeWindowsProgram(selectedFile)) {
      const form = new FormData();
      form.append("file", selectedFile);
      const res = await fetch("/api/upload", { method: "POST", body: form });
      if (res.ok) {
        const data = await res.json();
        if (data.investigation_id) {
          showMessage("Windows executable detected. Opening the full analysis…", "ok");
          window.location.href = "analysis.html?id=" + encodeURIComponent(data.investigation_id);
          return;
        }
      }
    }

    // Everything else, including disguised programs, gets the basic triage.
    const form = new FormData();
    form.append("file", selectedFile);
    const res = await fetch("/api/triage", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) {
      showMessage(typeof data.detail === "string" ? data.detail : "The file could not be checked.", "error");
      return;
    }
    showResult(data);
    if (data.investigation_id) {
      window.history.replaceState(null, "", window.location.pathname + "?id=" + data.investigation_id);
    }
    showMessage("Done. The file was never opened or executed.", "ok");
  } catch (err) {
    console.error(err);
    showMessage("Something went wrong. Press F12 and open Console to see why.", "error");
  } finally {
    analyzeBtn.disabled = !selectedFile;
  }
});

async function loadSaved(id) {
  analyzeBtn.disabled = true;
  showMessage("Loading saved investigation…", "");
  try {
    const res = await fetch("/api/analysis/" + encodeURIComponent(id));
    const data = await res.json();
    if (!res.ok) {
      showMessage(typeof data.detail === "string" ? data.detail : "Could not load that investigation.", "error");
      return;
    }
    if (data.kind !== "triage") {
      window.location.replace("analysis.html?id=" + encodeURIComponent(id));
      return;
    }
    fileLabel.textContent = "Saved investigation " + id + " (" + data.file_name + ")";
    showResult(data);
    showMessage("Showing a saved triage from " + data.created_at + ". The file was never opened or executed.", "ok");
  } catch (err) {
    console.error(err);
    showMessage("Something went wrong. Press F12 and open Console to see why.", "error");
  } finally {
    analyzeBtn.disabled = !selectedFile;
  }
}

const savedId = new URLSearchParams(window.location.search).get("id");
if (savedId) {
  if (ID_PATTERN.test(savedId)) {
    loadSaved(savedId);
  } else {
    showMessage("That investigation ID is not valid.", "error");
  }
}