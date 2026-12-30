const TIMELINE_BADGE = { Informational: "b-none", Low: "b-guard", Medium: "b-mod", High: "b-high" };

function tlLine(parent, label, text) {
  const p = document.createElement("p");
  p.className = "intent-line";
  const l = document.createElement("span");
  l.className = "intent-label";
  l.textContent = label;
  p.appendChild(l);
  p.appendChild(document.createTextNode(text)); // plain text only, never HTML
  parent.appendChild(p);
}

function renderTimeline(t) {
  document.getElementById("timelineSummary").textContent = t.summary;
  document.getElementById("timelineNote").textContent = t.note;

  const list = document.getElementById("timelineList");
  list.replaceChildren();

  t.events.forEach((e) => {
    const li = document.createElement("li");
    li.className = "tl-item";

    const step = document.createElement("span");
    step.className = "tl-step";
    step.textContent = String(e.step);
    li.appendChild(step);

    const head = document.createElement("div");
    head.className = "tl-head";
    const title = document.createElement("span");
    title.textContent = e.title;
    const badge = document.createElement("span");
    badge.className = "badge " + (TIMELINE_BADGE[e.confidence] || "b-none");
    badge.textContent = e.confidence === "Informational" ? "Informational" : e.confidence + " confidence";
    head.append(title, badge);
    li.appendChild(head);

    const body = document.createElement("div");
    body.className = "tl-body";
    tlLine(body, "What:", e.description);

    const evLabel = document.createElement("span");
    evLabel.className = "intent-label";
    evLabel.textContent = "Evidence:";
    body.appendChild(evLabel);
    const ul = document.createElement("ul");
    ul.className = "tl-evidence";
    e.evidence.forEach((line) => {
      const item = document.createElement("li");
      item.textContent = line; // plain text only, never HTML
      ul.appendChild(item);
    });
    body.appendChild(ul);

    tlLine(body, "Supporting API or string:", e.support.join(", "));
    if (e.mitre.length) tlLine(body, "MITRE ATT&CK:", e.mitre.join("; "));
    tlLine(body, "Why it is listed:", e.explanation);
    tlLine(body, "Limitations:", e.limitation);

    li.appendChild(body);
    list.appendChild(li);
  });

  document.getElementById("timelinePanel").hidden = false;
}