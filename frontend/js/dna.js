function renderDna(dna) {
  document.getElementById("dnaId").textContent = dna.id;
  document.getElementById("dnaHash").textContent = "SHA-256 of the feature set: " + dna.sha256;

  const grid = document.getElementById("dnaGrid");
  grid.replaceChildren();

  dna.rows.forEach((row) => {
    const wrap = document.createElement("div");
    wrap.className = "dna-row";

    const label = document.createElement("div");
    label.className = "dna-label";
    label.textContent = row.label + " (" + row.token_count + ")"; // plain text only, never HTML

    const cells = document.createElement("div");
    cells.className = "dna-cells";
    cells.style.gridTemplateColumns = "repeat(" + row.cells.length + ", 1fr)";
    row.cells.forEach((level, i) => {
      const cell = document.createElement("span");
      cell.className = "dna-cell";
      cell.dataset.level = String(level);
      cell.title = row.key === "entropy"
        ? "Entropy " + i + " to " + (i + 1) + ", level " + level
        : "Cell " + (i + 1) + ", level " + level;
      cells.appendChild(cell);
    });

    wrap.append(label, cells);
    grid.appendChild(wrap);
  });

  document.getElementById("dnaNote").textContent = dna.note;
  document.getElementById("dnaPanel").hidden = false;
}