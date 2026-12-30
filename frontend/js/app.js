async function checkBackend() {
  const el = document.getElementById("status");
  try {
    const res = await fetch("/api/health");
    const data = await res.json();
    el.textContent = `Backend online — ${data.app} v${data.version}`;
    el.classList.add("ok");
  } catch (err) {
    el.textContent = "Backend unreachable";
    el.classList.add("fail");
  }
}
checkBackend();