const CONFIDENCE_BADGE = { None: "b-none", Low: "b-guard", Medium: "b-mod", High: "b-high" };

function intentLine(parent, label, text) {
  const p = document.createElement("p");
  p.className = "intent-line";
  const l = document.createElement("span");
  l.className = "intent-label";
  l.textContent = label;
  p.appendChild(l);
  p.appendChild(document.createTextNode(text)); // plain text only, never HTML
  parent.appendChild(p);
}

function renderIntent(intent) {
  document.getElementById("intentSummary").textContent = intent.summary;
  const list = document.getElementById("intentList");
  list.replaceChildren();

  intent.categories.forEach((c) => {
    const details = document.createElement("details");
    details.className = "intent-card";
    details.open = c.confidence !== "None";

    const summary = document.createElement("summary");
    const title = document.createElement("span");
    title.textContent = c.title;
    const badge = document.createElement("span");
    badge.className = "badge " + (CONFIDENCE_BADGE[c.confidence] || "b-none");
    badge.textContent = c.confidence === "None" ? "No evidence" : c.confidence + " confidence";
    summary.append(title, badge);
    details.appendChild(summary);

    const body = document.createElement("div");
    body.className = "intent-body";
    intentLine(body, "Explanation:", c.explanation);

    if (c.combinations.length) intentLine(body, "API combinations:", c.combinations.join(", "));
    if (c.apis.length) intentLine(body, "Supporting APIs:", c.apis.map((a) => a.api).join(", "));
    if (c.strings.length) {
      const more = c.strings_total > c.strings.length ? "  (+" + (c.strings_total - c.strings.length) + " more)" : "";
      intentLine(body, "Related strings:", c.strings.join("  |  ") + more);
    }
    if (c.yara_rules.length) {
      intentLine(body, "YARA rules:", c.yara_rules.map((r) => r.rule + " (" + r.severity + ")").join(", "));
    }
    if (c.structural.length) intentLine(body, "Structural hints:", c.structural.join("; "));

    if (c.mitre.length) {
      intentLine(body, "MITRE ATT&CK:", c.mitre.map((m) => m.id + " " + m.name + " (" + m.why + ")").join("  |  "));
    } else if (c.confidence !== "None") {
      intentLine(body, "MITRE ATT&CK:", "No technique is referenced because the evidence is not specific and corroborated enough.");
    }

    intentLine(body, "How confidence was reached:", c.basis.join("; "));
    intentLine(body, "Limitations:", c.limitations);

    details.appendChild(body);
    list.appendChild(details);
  });

  document.getElementById("intentPanel").hidden = false;
}