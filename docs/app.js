(() => {
  const toggleBtn = document.getElementById("power-toggle");
  const statusBadge = document.getElementById("status-badge");
  const statusHint = document.getElementById("status-hint");
  const blockedCountEl = document.getElementById("blocked-count");
  const liveLogEl = document.getElementById("live-log");

  if (!toggleBtn || !statusBadge || !statusHint || !blockedCountEl || !liveLogEl) {
    return;
  }

  const sampleQueries = [
    { domain: "googleads.g.doubleclick.net", blocked: true },
    { domain: "ads.applovin.com", blocked: true },
    { domain: "api.github.com", blocked: false },
    { domain: "app-measurement.com", blocked: true },
    { domain: "unityads.unity3d.com", blocked: true },
    { domain: "netbanking.hdfcbank.com", blocked: false },
    { domain: "adservice.google.com", blocked: true },
    { domain: "analytics.tiktok.com", blocked: true }
  ];

  let isActive = true;
  let blockedCount = 1248;
  let queryIndex = 0;

  function renderState() {
    toggleBtn.classList.toggle("active", isActive);
    toggleBtn.setAttribute("aria-pressed", String(isActive));
    statusBadge.classList.toggle("active", isActive);
    statusBadge.textContent = isActive ? "PROTECTION ACTIVE" : "PROTECTION OFF";
    statusHint.textContent = isActive
      ? "DNS sinkhole active on 10.233.0.2/32 (banking apps bypassed)"
      : "Standby mode — tap the power button to re-enable filtering";
  }

  function pushSampleQuery() {
    if (!isActive) {
      return;
    }

    const entry = sampleQueries[queryIndex % sampleQueries.length];
    queryIndex += 1;

    if (entry.blocked) {
      blockedCount += 1;
      blockedCountEl.textContent = blockedCount.toLocaleString();
    }

    const row = document.createElement("div");
    row.className = `log-row ${entry.blocked ? "blocked" : "allow"}`;

    const tag = document.createElement("span");
    tag.className = "log-tag";
    tag.textContent = entry.blocked ? "BLOCK" : "ALLOW";

    const domain = document.createElement("code");
    domain.textContent = entry.domain;

    const target = document.createElement("span");
    target.textContent = entry.blocked ? "0.0.0.0" : "1.1.1.1";

    row.append(tag, domain, target);
    liveLogEl.prepend(row);

    while (liveLogEl.children.length > 3) {
      liveLogEl.removeChild(liveLogEl.lastElementChild);
    }
  }

  toggleBtn.addEventListener("click", () => {
    isActive = !isActive;
    renderState();
  });

  renderState();
  window.setInterval(pushSampleQuery, 2400);
})();
