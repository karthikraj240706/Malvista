const MAX_MB = 20;
const ALLOWED = [".exe", ".dll", ".sys", ".scr", ".bin"];
const ID_PATTERN = /^MV-\d{8}-[0-9A-F]{6}$/;

const dropZone = document.getElementById("dropZone");
const fileInput = document.getElementById("fileInput");
const fileLabel = document.getElementById("fileLabel");
const analyzeBtn = document.getElementById("analyzeBtn");
const message = document.getElementById("message");
const resultBox = document.getElementById("result");
const resultList = document.getElementById("resultList");
const riskPanel = document.getElementById("riskPanel");
const intentPanel = document.getElementById("intentPanel");
const timelinePanel = document.getElementById("timelinePanel");
const dnaPanel = document.getElementById("dnaPanel");
const sectionsPanel = document.getElementById("sectionsPanel");
const sectionsBody = document.getElementById("sectionsBody");
const combosPanel = document.getElementById("combosPanel");
const combosList = document.getElementById("combosList");
const importsPanel = document.getElementById("importsPanel");
const importsSummary = document.getElementById("importsSummary");
const capBody = document.getElementById("capBody");
const importList = document.getElementById("importList");
const importSearch = document.getElementById("importSearch");
const stringsPanel = document.getElementById("stringsPanel");
const stringsSummary = document.getElementById("stringsSummary");
const stringCounts = document.getElementById("stringCounts");
const stringSearch = document.getElementById("stringSearch");
const stringCategory = document.getElementById("stringCategory");
const stringsShown = document.getElementById("stringsShown");
const stringList = document.getElementById("stringList");
const yaraPanel = document.getElementById("yaraPanel");
const yaraSummary = document.getElementById("yaraSummary");
const yaraList = document.getElementById("yaraList");

let selectedFile = null;
let allStrings = [];

function showMessage(text, kind) {
  message.textContent = text; // plain text only, never HTML
  message.className = "message " + (kind || "");
}

function hidePanels() {
  [resultBox, riskPanel, intentPanel, timelinePanel, dnaPanel, sectionsPanel, combosPanel, importsPanel, stringsPanel, yaraPanel].forEach((p) => {
    p.hidden = true;
  });
  resultList.replaceChildren();
  sectionsBody.replaceChildren();
}

function chooseFile(file) {
  selectedFile = null;
  analyzeBtn.disabled = true;
  hidePanels();
  window.history.replaceState(null, "", window.location.pathname); // forget any saved-investigation ID in the address

  const dot = file.name.lastIndexOf(".");
  const ext = dot >= 0 ? file.name.slice(dot).toLowerCase() : "";
  if (!ALLOWED.includes(ext)) {
    fileLabel.textContent = "No file selected";
    showMessage("Unsupported file type. Allowed: " + ALLOWED.join(", "), "error");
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

function addRow(label, value) {
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  dd.textContent = String(value); // textContent keeps everything as plain text
  resultList.append(dt, dd);
}

function addCell(row, text) {
  const td = document.createElement("td");
  td.textContent = text; // plain text only, never HTML
  row.appendChild(td);
}

/* Shows one complete analysis, whether it was just made or loaded from the saved history. */
function showResult(data) {
  addRow("Investigation ID", data.investigation_id || "Not saved (storage problem)");
  addRow("Analyzed at", data.created_at || "Not saved");
  addRow("File name", data.file_name);
  addRow("Size", data.size_bytes.toLocaleString() + " bytes");
  addRow("SHA-256", data.sha256);
  addRow("MD5", data.md5);
  addRow("Architecture", data.pe.architecture);
  addRow("Format", data.pe.format);
  addRow("Type", data.pe.file_kind);
  addRow("Subsystem", data.pe.subsystem);
  addRow("Compile time", data.pe.compile_time_utc);
  addRow("Entry point", data.pe.entry_point_rva);
  addRow("Image base", data.pe.image_base);
  addRow("Sections", data.pe.number_of_sections);
  addRow("Timestamp note", data.pe.compile_time_note);
  addRow("File entropy", data.file_entropy + " / 8");
  addRow("Status", data.note);
  resultBox.hidden = false;

  renderRisk(data.risk);
  renderIntent(data.intent);
  renderTimeline(data.timeline);
  renderDna(data.dna);
  renderSections(data.sections);
  renderCombos(data.imports.combinations);
  renderImports(data.imports);
  renderStrings(data.strings);
  renderYara(data.yara);
}

analyzeBtn.addEventListener("click", async () => {
  if (!selectedFile) return;
  analyzeBtn.disabled = true;
  showMessage("Uploading and analyzing…", "");
  hidePanels();

  const form = new FormData();
  form.append("file", selectedFile);

  try {
    const res = await fetch("/api/upload", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) {
      showMessage(typeof data.detail === "string" ? data.detail : "Upload failed.", "error");
      return;
    }
    showResult(data);
    if (data.investigation_id) {
      window.history.replaceState(null, "", window.location.pathname + "?id=" + data.investigation_id);
    }
    showMessage("Done. The file was never executed.", "ok");
  } catch (err) {
    console.error(err);
    showMessage("Something went wrong. Press F12 and open Console to see why.", "error");
  } finally {
    analyzeBtn.disabled = false;
  }
});

/* ---------- Saved investigations ---------- */
async function loadSaved(id) {
  analyzeBtn.disabled = true;
  showMessage("Loading saved investigation…", "");
  hidePanels();
  try {
    const res = await fetch("/api/analysis/" + encodeURIComponent(id));
    const data = await res.json();
    if (!res.ok) {
      showMessage(typeof data.detail === "string" ? data.detail : "Could not load that investigation.", "error");
      return;
    }
    fileLabel.textContent = "Saved investigation " + id + " (" + data.file_name + ")";
    showResult(data);
    showMessage("Showing a saved analysis from " + data.created_at + ". The file was never executed.", "ok");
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

/* ---------- Sections ---------- */
function renderSections(sections) {
  sectionsBody.replaceChildren();
  sections.forEach((s) => {
    const tr = document.createElement("tr");
    addCell(tr, s.name);
    addCell(tr, s.virtual_size.toLocaleString());
    addCell(tr, s.raw_size.toLocaleString());
    addCell(tr, s.entropy.toFixed(2));
    addCell(tr, s.permissions);

    const flagCell = document.createElement("td");
    if (s.flags.length === 0) {
      flagCell.textContent = "None";
    } else {
      s.flags.forEach((f) => {
        const span = document.createElement("span");
        span.className = "badge " + (f.level === "warn" ? "b-high" : "b-guard");
        span.textContent = f.text;
        span.title = f.explanation;
        flagCell.appendChild(span);
        flagCell.appendChild(document.createTextNode(" "));
      });
    }
    tr.appendChild(flagCell);
    sectionsBody.appendChild(tr);
  });
  sectionsPanel.hidden = false;
}

/* ---------- Imports ---------- */
function renderCombos(combos) {
  combosList.replaceChildren();
  if (combos.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No suspicious API combinations found.";
    combosList.appendChild(li);
  } else {
    combos.forEach((c) => {
      const li = document.createElement("li");
      const name = document.createElement("span");
      name.className = "yara-name";
      name.textContent = c.name + "  (confidence: " + c.confidence + ")";
      const apis = document.createElement("span");
      apis.textContent = "APIs found: " + c.apis_found.join(", ");
      const why = document.createElement("span");
      why.className = "muted";
      why.textContent = c.explanation;
      li.append(name, apis, why);
      combosList.appendChild(li);
    });
  }
  combosPanel.hidden = false;
}

function renderImports(imp) {
  importsSummary.textContent =
    imp.dll_count + " DLLs, " + imp.api_count + " imported functions" +
    (imp.ordinal_imports ? ", " + imp.ordinal_imports + " imported by number only" : "") + ".";

  capBody.replaceChildren();
  if (imp.capabilities.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.textContent = "No known capability-related APIs found.";
    tr.appendChild(td);
    capBody.appendChild(tr);
  } else {
    imp.capabilities.forEach((c) => {
      const tr = document.createElement("tr");
      addCell(tr, c.api);
      addCell(tr, c.dll);
      addCell(tr, c.category);
      addCell(tr, c.description);
      capBody.appendChild(tr);
    });
  }

  importList.replaceChildren();
  imp.dlls.forEach((d) => {
    const details = document.createElement("details");
    details.className = "dll";
    const summary = document.createElement("summary");
    summary.textContent = d.name + " (" + d.apis.length + ")";
    const body = document.createElement("div");
    body.className = "dll-apis";
    body.textContent = d.apis.join(", ");
    details.append(summary, body);
    details.dataset.search = (d.name + " " + d.apis.join(" ")).toLowerCase();
    importList.appendChild(details);
  });
  importSearch.value = "";
  importsPanel.hidden = false;
}

importSearch.addEventListener("input", () => {
  const q = importSearch.value.trim().toLowerCase();
  importList.querySelectorAll("details").forEach((d) => {
    const match = q === "" || d.dataset.search.includes(q);
    d.style.display = match ? "" : "none";
    d.open = q !== "" && match;
  });
});

/* ---------- Strings ---------- */
function renderStrings(s) {
  allStrings = s.items;
  stringsSummary.textContent =
    s.unique.toLocaleString() + " unique strings found (" + s.total_found.toLocaleString() + " in total)." +
    (s.scan_truncated ? " The scan stopped early because the file is very large." : "");

  stringCounts.replaceChildren();
  stringCategory.replaceChildren();
  const allOption = document.createElement("option");
  allOption.value = "";
  allOption.textContent = "All strings";
  stringCategory.appendChild(allOption);

  Object.entries(s.category_counts).forEach(([name, count]) => {
    if (count === 0) return;
    const chip = document.createElement("span");
    chip.className = "badge b-guard";
    chip.textContent = name + ": " + count;
    stringCounts.appendChild(chip);
    stringCounts.appendChild(document.createTextNode(" "));

    const option = document.createElement("option");
    option.value = name;
    option.textContent = name + " (" + count + ")";
    stringCategory.appendChild(option);
  });

  stringSearch.value = "";
  drawStrings();
  stringsPanel.hidden = false;
}

function drawStrings() {
  const q = stringSearch.value.trim().toLowerCase();
  const cat = stringCategory.value;
  const matches = allStrings.filter((item) => {
    const catOk = cat === "" || item.categories.includes(cat);
    const textOk = q === "" || item.value.toLowerCase().includes(q);
    return catOk && textOk;
  });
  const shown = matches.slice(0, 300);

  stringList.replaceChildren();
  shown.forEach((item) => {
    const li = document.createElement("li");
    li.className = "string-item";
    const text = document.createElement("span");
    text.className = "string-text";
    text.textContent = item.value; // plain text only, never HTML
    li.appendChild(text);
    const enc = document.createElement("span");
    enc.className = "tag";
    enc.textContent = item.encoding;
    li.appendChild(enc);
    item.categories.forEach((c) => {
      const tag = document.createElement("span");
      tag.className = "tag tag-flag";
      tag.textContent = c;
      li.appendChild(tag);
    });
    stringList.appendChild(li);
  });

  stringsShown.textContent =
    matches.length === 0
      ? "No strings match."
      : "Showing " + shown.length + " of " + matches.length + " matching strings.";
}

stringSearch.addEventListener("input", drawStrings);
stringCategory.addEventListener("change", drawStrings);

/* ---------- YARA ---------- */
const SEVERITY_BADGE = { high: "b-high", medium: "b-mod", low: "b-guard", info: "b-low" };

function renderYara(y) {
  yaraList.replaceChildren();
  if (!y.available) {
    yaraSummary.textContent = "YARA scanning is unavailable. Check the server terminal for details.";
  } else if (y.matches.length === 0) {
    yaraSummary.textContent = y.rules_loaded + " rules checked, none matched. That does not prove the file is safe.";
  } else {
    yaraSummary.textContent = y.matches.length + " of " + y.rules_loaded + " rules matched.";
  }

  y.matches.forEach((m) => {
    const li = document.createElement("li");

    const head = document.createElement("div");
    const name = document.createElement("span");
    name.className = "yara-name";
    name.textContent = m.rule + " ";
    const badge = document.createElement("span");
    badge.className = "badge " + (SEVERITY_BADGE[m.severity] || "b-low");
    badge.textContent = m.severity;
    head.append(name, badge);
    li.appendChild(head);

    const lines = [
      m.description,
      m.category ? "Category: " + m.category : "",
      m.reference ? "Reference: " + m.reference : "",
      m.limitation ? "Limitation: " + m.limitation : ""
    ];
    lines.filter(Boolean).forEach((text) => {
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent = text; // plain text only, never HTML
      li.appendChild(span);
    });

    m.evidence.forEach((e) => {
      const ev = document.createElement("span");
      ev.className = "string-text";
      ev.textContent = e.identifier + " at " + e.offset + ": " + e.data;
      li.appendChild(ev);
    });

    yaraList.appendChild(li);
  });
  yaraPanel.hidden = false;
}