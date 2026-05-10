/**
 * SocialGuard Popup Script
 */

async function sendMessage(type, payload = {}) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type, ...payload }, (response) => {
      resolve(response || {});
    });
  });
}

async function loadStats() {
  const response = await sendMessage("GET_STATS");
  if (!response.success) return;
  const { stats } = response;
  document.getElementById("statBlocked").textContent = stats.blocked || 0;
  document.getElementById("statWarned").textContent = stats.warned || 0;
  document.getElementById("statScanned").textContent = stats.totalScanned || 0;
}

async function loadAllowlist() {
  const response = await sendMessage("GET_ALLOWLIST");
  const container = document.getElementById("allowlistContainer");

  if (!response.success || !response.allowlist || response.allowlist.length === 0) {
    container.innerHTML = '<div class="empty-state">No trusted sites added yet</div>';
    return;
  }

  container.innerHTML = response.allowlist
    .map(
      (site) => `
      <div class="allowlist-item">
        <span>${escapeHtml(site)}</span>
        <button class="allowlist-remove" data-site="${escapeHtml(site)}" title="Remove">×</button>
      </div>
    `
    )
    .join("");

  container.querySelectorAll(".allowlist-remove").forEach((btn) => {
    btn.addEventListener("click", async () => {
      // Reload without that site (we re-fetch the full list and filter)
      const data = await chrome.storage.local.get("sg_allowlist");
      const updated = (data.sg_allowlist || []).filter((s) => s !== btn.dataset.site);
      await chrome.storage.local.set({ sg_allowlist: updated });
      loadAllowlist();
    });
  });
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function loadToggleState() {
  const data = await chrome.storage.local.get("sg_enabled");
  const enabled = data.sg_enabled !== false; // default true
  setToggleState(enabled);
}

function setToggleState(enabled) {
  const btn = document.getElementById("toggleBtn");
  const banner = document.getElementById("statusBanner");
  const statusText = document.getElementById("statusText");

  if (enabled) {
    btn.classList.add("active");
    banner.classList.remove("inactive");
    statusText.textContent = "Protection Active";
  } else {
    btn.classList.remove("active");
    banner.classList.add("inactive");
    statusText.textContent = "Protection Disabled";
  }
}

document.getElementById("toggleBtn").addEventListener("click", async () => {
  const data = await chrome.storage.local.get("sg_enabled");
  const current = data.sg_enabled !== false;
  const next = !current;
  await chrome.storage.local.set({ sg_enabled: next });
  setToggleState(next);
});

document.getElementById("clearAllowlistBtn").addEventListener("click", async () => {
  await sendMessage("CLEAR_ALLOWLIST");
  loadAllowlist();
});

// Init
loadStats();
loadAllowlist();
loadToggleState();
