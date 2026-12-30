const ID_PATTERN = /^MV-\d{8}-[0-9A-F]{6}$/;
const BADGE = { Low: "b-low", Guarded: "b-guard", Moderate: "b-mod", High: "b-high", Critical: "b-crit" };

const id = new URLSearchParams(window.location.search).get("id");
const pickerPanel = document.getElementById("pickerPanel");
const pickerNote = document.getElementById("pickerNote");
const pickerList = document.getElementById("pickerList");
const chatPanel = document.getElementById("chatPanel");
const conversation = document.getElementById("conversation");
const askForm = document.getElementById("askForm");
const askInput = document.getElementById("askInput");
const message = document.getElementById("message");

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

async function showPicker(note) {
  pickerNote.textContent = note;
  pickerList.replaceChildren();
  try {
    const res = await fetch("/api/history?limit=100");
    const data = await res.json();
    if (data.items.length === 0) {
      pickerNote.textContent = (note ? note + " " : "") + "No analyses are saved yet. Analyze a file first.";
    }
    data.items.forEach((i) => {
      const li = el("li");
      const link = el("a", "picker-link", i.investigation_id + "  ·  " + i.file_name + "  ·  risk " + i.risk_score + " " + i.risk_category);
      link.href = "investigator.html?id=" + encodeURIComponent(i.investigation_id);
      li.appendChild(link);
      pickerList.appendChild(li);
    });
  } catch (err) {
    console.error(err);
    pickerNote.textContent = "Could not load the saved investigations.";
  }
  pickerPanel.hidden = false;
}

function renderAnswer(a) {
  const card = el("div", "qa-answer");
  card.appendChild(el("h4", "qa-title", a.title));
  a.answer.forEach((p) => card.appendChild(el("p", "qa-p", p)));

  if (a.evidence.length) {
    const label = a.intent === "unknown" ? "Try asking:" : a.intent === "next_steps" ? "Steps:" : "Evidence:";
    card.appendChild(el("p", "qa-label", label));
    const list = el("ul", "qa-list");
    a.evidence.forEach((line) => list.appendChild(el("li", "", line)));
    card.appendChild(list);
  }
  if (a.limitations.length) {
    card.appendChild(el("p", "qa-label", "Limitations:"));
    const list = el("ul", "qa-limits");
    a.limitations.forEach((line) => list.appendChild(el("li", "", line)));
    card.appendChild(list);
  }
  if (a.sources.length) card.appendChild(el("p", "qa-sources", "Based on: " + a.sources.join(", ")));
  card.appendChild(el("p", "qa-note", a.note));
  return card;
}

async function ask(question) {
  const text = question.trim();
  if (!text) return;
  askInput.value = "";
  showMessage("", "");
  conversation.appendChild(el("div", "qa-question", text));
  const pending = el("div", "qa-answer", "Looking through the analysis…");
  conversation.appendChild(pending);
  pending.scrollIntoView({ behavior: "smooth", block: "nearest" });

  try {
    const res = await fetch("/api/investigate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ investigation_id: id, question: text })
    });
    const data = await res.json();
    if (!res.ok) {
      pending.textContent = typeof data.detail === "string" ? data.detail : "Could not answer that question.";
      return;
    }
    const card = renderAnswer(data);
    pending.replaceWith(card);
    card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) {
    console.error(err);
    pending.textContent = "Could not reach the server.";
  }
}

async function start() {
  if (!id) {
    await showPicker("Pick a saved investigation to ask questions about.");
    return;
  }
  if (!ID_PATTERN.test(id)) {
    await showPicker("That investigation ID is not valid.");
    return;
  }
  try {
    const [res, qRes] = await Promise.all([
      fetch("/api/analysis/" + encodeURIComponent(id)),
      fetch("/api/investigator/questions")
    ]);
    if (!res.ok) {
      await showPicker("That investigation was not found.");
      return;
    }
    const data = await res.json();
    const questions = (await qRes.json()).questions;

    document.getElementById("invFile").textContent = data.file_name;
    document.getElementById("invMeta").textContent =
      id + "  ·  analyzed " + data.created_at + "  ·  SHA-256 " + data.sha256.slice(0, 16) + "…";
    const badge = document.getElementById("invRisk");
    badge.textContent = "risk " + data.risk.score + " " + data.risk.category;
    badge.className = "badge " + (BADGE[data.risk.category] || "b-low");

    const box = document.getElementById("suggestions");
    questions.forEach((q) => {
      const button = el("button", "suggest", q);
      button.type = "button";
      button.addEventListener("click", () => ask(q));
      box.appendChild(button);
    });
    chatPanel.hidden = false;
  } catch (err) {
    console.error(err);
    await showPicker("Something went wrong loading that investigation.");
  }
}

askForm.addEventListener("submit", (event) => {
  event.preventDefault();
  ask(askInput.value);
});

start();