const STATE_BADGE = {
  no_model: ["Unavailable (no trained model)", "b-none"],
  no_card: ["Model not usable (no model card)", "b-mod"],
  no_extractor: ["Model installed, not connected", "b-mod"],
  ready: ["Ready", "b-low"]
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text; // plain text only, never HTML
  return node;
}

function addRow(dl, label, value) {
  dl.append(el("dt", "", label), el("dd", "", String(value)));
}

function num(value) {
  return value.toFixed(4);
}

function renderCard(card) {
  const prov = document.getElementById("mlProvenance");
  prov.replaceChildren();
  addRow(prov, "Dataset", card.dataset.name);
  addRow(prov, "Dataset license", card.dataset.license);
  addRow(prov, "Data file", card.dataset.file_name);
  addRow(prov, "Data file SHA-256", card.dataset.file_sha256);
  addRow(prov, "Feature source", card.feature_source);
  addRow(prov, "Number of features", card.n_features);
  addRow(prov, "Trained at", card.trained_at_utc);
  addRow(prov, "Chosen model", card.chosen_model);
  addRow(prov, "Selection rule", card.selection_rule);
  const s = card.samples;
  addRow(prov, "Samples", "fit " + s.fit + ", validation " + s.validation + ", test " + s.test +
    " (" + s.test_malicious + " malicious, " + s.test_benign + " benign)");
  addRow(prov, "Training rows removed (also in test set)", s.train_rows_removed_for_overlap_with_test);

  const body = document.getElementById("mlMetrics");
  body.replaceChildren();
  Object.keys(card.models).forEach((name) => {
    ["validation", "test"].forEach((split) => {
      const m = card.models[name][split];
      const tr = el("tr");
      const label = name + (name === card.chosen_model ? " (chosen)" : "");
      [label, split, num(m.accuracy), num(m.precision), num(m.recall), num(m.f1), num(m.roc_auc)]
        .forEach((text) => tr.appendChild(el("td", "", text)));
      body.appendChild(tr);
    });
  });

  const cm = card.models[card.chosen_model].test.confusion_matrix;
  const matrix = document.getElementById("mlMatrix");
  matrix.replaceChildren();
  const head = el("tr");
  head.append(el("th", "", ""), el("th", "", "Predicted benign"), el("th", "", "Predicted malicious"));
  const row1 = el("tr");
  row1.append(el("th", "", "Actually benign"), el("td", "good", String(cm.tn)), el("td", "bad", String(cm.fp)));
  const row2 = el("tr");
  row2.append(el("th", "", "Actually malicious"), el("td", "bad", String(cm.fn)), el("td", "good", String(cm.tp)));
  matrix.append(head, row1, row2);

  const features = document.getElementById("mlFeatures");
  features.replaceChildren();
  card.top_features.forEach((f) => {
    const li = el("li", "string-item");
    li.appendChild(el("span", "string-text", f.feature));
    li.appendChild(el("span", "tag", "importance " + f.importance));
    features.appendChild(li);
  });

  const notes = document.getElementById("mlNotes");
  notes.replaceChildren();
  card.notes.forEach((n) => notes.appendChild(el("li", "", n)));

  document.getElementById("mlDetails").hidden = false;
}

async function load() {
  const badge = document.getElementById("mlBadge");
  const message = document.getElementById("mlMessage");
  try {
    const [mlRes, healthRes] = await Promise.all([fetch("/api/ml/status"), fetch("/api/health")]);
    const ml = await mlRes.json();
    const health = await healthRes.json();

    const info = STATE_BADGE[ml.state] || ["Unknown", "b-none"];
    badge.textContent = info[0];
    badge.className = "badge " + info[1];
    message.textContent = ml.message;
    if (ml.card) renderCard(ml.card);

    const app = document.getElementById("appInfo");
    app.replaceChildren();
    addRow(app, "Application", health.app + " v" + health.version);
    addRow(app, "Maximum upload size", health.max_upload_mb + " MB");
    addRow(app, "Notice", health.notice);
  } catch (err) {
    console.error(err);
    badge.textContent = "Could not reach the server";
    badge.className = "badge b-high";
  }
}

load();