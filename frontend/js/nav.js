// One shared sidebar for every page. To add or rename a menu item, change this list only.
const NAV_ITEMS = [
  { key: "overview", label: "Overview", href: "dashboard.html" },
  { key: "analyze", label: "Analyze File", href: "triage.html" },
  { key: "intelligence", label: "Malware Intelligence", href: "investigator.html" },
  { key: "dna", label: "Digital DNA", href: "dna.html" },
  { key: "compare", label: "Compare Samples", href: "compare.html" },
  { key: "history", label: "Analysis History", href: "history.html" },
  { key: "reports", label: "Reports", href: "reports.html" },
  { key: "settings", label: "Settings", href: "settings.html" }
];

(function buildSidebar() {
  const aside = document.getElementById("sidebar");
  if (!aside) return;
  const active = aside.dataset.active;

  const brand = document.createElement("div");
  brand.className = "brand";
  const brandName = document.createElement("span");
  brandName.className = "brand-name";
  brandName.textContent = "MALVISTA";
  const brandSub = document.createElement("span");
  brandSub.className = "brand-sub";
  brandSub.textContent = "Static Malware Intelligence";
  brand.append(brandName, brandSub);

  const nav = document.createElement("nav");
  nav.className = "nav";
  NAV_ITEMS.forEach((item) => {
    const link = document.createElement("a");
    link.href = item.href;
    link.className = "nav-item" + (item.key === active ? " active" : "");
    link.textContent = item.label;
    nav.appendChild(link);
  });

  const foot = document.createElement("div");
  foot.className = "sidebar-foot";
  foot.appendChild(document.createTextNode("Educational static analyzer."));
  foot.appendChild(document.createElement("br"));
  foot.appendChild(document.createTextNode("Files are never executed."));

  aside.replaceChildren(brand, nav, foot);
})();