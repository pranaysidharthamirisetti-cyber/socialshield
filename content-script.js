/**
 * SocialGuard Content Script
 * Scans links, DMs, captions, and login forms in real time on
 * Instagram, Facebook, and Snapchat.
 */

const PLATFORM = (() => {
  const h = location.hostname;
  if (h.includes("instagram")) return "instagram";
  if (h.includes("facebook")) return "facebook";
  if (h.includes("snapchat")) return "snapchat";
  return "unknown";
})();

const MIN_SCORE_TO_WARN = 35;
const MIN_SCORE_TO_BLOCK = 65;

const pendingLinks = new WeakMap();
const scannedLinks = new WeakSet();

let overlayVisible = false;
let pendingNavigation = null;

// ─── Overlay ─────────────────────────────────────────────────────────────────

function getLevelIcon(level) {
  if (level === "high") return "🚨";
  if (level === "medium") return "⚠️";
  return "⚡";
}

function getLevelTitle(level) {
  if (level === "high") return "Dangerous Link Blocked";
  if (level === "medium") return "Suspicious Link Detected";
  return "Potentially Risky Link";
}

function getLevelSubtitle(level) {
  if (level === "high") return "This link shows strong signs of phishing or fraud.";
  if (level === "medium") return "This link has unusual characteristics. Proceed with caution.";
  return "This link has minor risk signals. Review before continuing.";
}

function showWarning({ url, score, reasons, level }, onProceed, onBack) {
  if (overlayVisible) removeOverlay();
  overlayVisible = true;

  const overlay = document.createElement("div");
  overlay.id = "socialguard-overlay";

  const reasonsHtml = reasons.length
    ? reasons
        .map(
          (r) =>
            `<div class="sg-reason-item"><div class="sg-reason-dot"></div><span>${escapeHtml(r)}</span></div>`
        )
        .join("")
    : '<div class="sg-reason-item"><div class="sg-reason-dot"></div><span>Unusual URL pattern detected</span></div>';

  const displayUrl = url.length > 80 ? url.slice(0, 80) + "…" : url;

  overlay.innerHTML = `
    <div class="sg-backdrop"></div>
    <div class="sg-modal sg-${level}">
      <div class="sg-header">
        <div class="sg-icon">${getLevelIcon(level)}</div>
        <div class="sg-title">
          <h2>${getLevelTitle(level)}</h2>
          <p class="sg-subtitle">${getLevelSubtitle(level)}</p>
        </div>
      </div>
      <div class="sg-risk-bar-container">
        <div class="sg-risk-label">
          <span>Risk Score</span>
          <span class="sg-risk-score">${score}/100</span>
        </div>
        <div class="sg-risk-bar">
          <div class="sg-risk-bar-fill" style="width: 0%"></div>
        </div>
      </div>
      <div class="sg-url-preview">${escapeHtml(displayUrl)}</div>
      <div class="sg-reasons">
        <h3>Why we flagged this</h3>
        ${reasonsHtml}
      </div>
      <div class="sg-actions">
        <button class="sg-btn-back">← Go back to safety</button>
        <button class="sg-btn-proceed">I understand the risks — proceed anyway</button>
      </div>
      <div class="sg-footer">Protected by <strong>SocialGuard</strong></div>
    </div>
  `;

  document.body.appendChild(overlay);

  // Animate risk bar
  requestAnimationFrame(() => {
    const fill = overlay.querySelector(".sg-risk-bar-fill");
    if (fill) fill.style.width = score + "%";
  });

  overlay.querySelector(".sg-btn-back").addEventListener("click", () => {
    removeOverlay();
    if (onBack) onBack();
  });

  overlay.querySelector(".sg-btn-proceed").addEventListener("click", () => {
    removeOverlay();
    chrome.runtime.sendMessage({ type: "ALLOW_URL", url });
    if (onProceed) onProceed();
  });

  overlay.querySelector(".sg-backdrop").addEventListener("click", () => {
    removeOverlay();
    if (onBack) onBack();
  });
}

function removeOverlay() {
  const existing = document.getElementById("socialguard-overlay");
  if (existing) existing.remove();
  overlayVisible = false;
  pendingNavigation = null;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ─── URL Checking ─────────────────────────────────────────────────────────────

function checkUrl(url, contextText = "") {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type: "CHECK_URL", url, contextText }, (response) => {
      if (chrome.runtime.lastError || !response || !response.success) {
        resolve({ score: 0, reasons: [], level: "safe" });
      } else {
        resolve(response.result);
      }
    });
  });
}

// ─── Link Interception ────────────────────────────────────────────────────────

async function handleLinkClick(event, anchor) {
  const url = anchor.href;
  if (!url || url.startsWith("javascript:") || url.startsWith("mailto:") || url.startsWith("#")) return;

  const contextText = getContextText(anchor);
  const result = await checkUrl(url, contextText);

  if (result.score < MIN_SCORE_TO_WARN) return;

  event.preventDefault();
  event.stopImmediatePropagation();

  showWarning(
    { url, ...result },
    () => {
      window.open(url, anchor.target || "_self");
    },
    () => {}
  );
}

function getContextText(element) {
  const parent = element.closest("[data-testid], article, [role='article'], [role='main'], div[class*='message'], div[class*='dm']");
  if (parent) return parent.innerText?.slice(0, 500) || "";
  return element.innerText || element.title || "";
}

function attachLinkListener(anchor) {
  if (scannedLinks.has(anchor)) return;
  scannedLinks.add(anchor);

  const url = anchor.href;
  if (!url || url.startsWith("javascript:") || url.startsWith("mailto:") || url.startsWith("#")) return;
  if (isSameSiteSafeLink(url)) return;

  anchor.addEventListener("click", (e) => handleLinkClick(e, anchor), { capture: true });
  preCheckLink(anchor, url);
}

function isSameSiteSafeLink(url) {
  try {
    const linkHost = new URL(url).hostname.replace(/^www\./, "");
    const pageHost = location.hostname.replace(/^www\./, "");
    return linkHost === pageHost || linkHost.endsWith("." + pageHost);
  } catch {
    return false;
  }
}

async function preCheckLink(anchor, url) {
  const contextText = getContextText(anchor);
  const result = await checkUrl(url, contextText);
  if (result.score < MIN_SCORE_TO_WARN) return;
  markDangerousLink(anchor, result);
}

function markDangerousLink(anchor, result) {
  if (result.score >= MIN_SCORE_TO_BLOCK) {
    anchor.setAttribute("data-sg-blocked", "true");
    anchor.setAttribute("data-sg-score", result.score);
    anchor.title = `⚠️ SocialGuard: Risk score ${result.score}/100 — ${result.reasons[0] || "Suspicious link"}`;
  }

  const badge = document.createElement("span");
  badge.className = `socialguard-link-badge sg-${result.level}`;
  badge.textContent = "!";
  badge.title = `SocialGuard risk: ${result.score}/100`;
  badge.addEventListener("click", (e) => {
    e.stopPropagation();
    e.preventDefault();
    showWarning({ url: anchor.href, ...result }, () => window.open(anchor.href, "_self"), () => {});
  });

  if (!anchor.parentElement?.classList.contains("socialguard-link-wrapper")) {
    const wrapper = document.createElement("span");
    wrapper.className = "socialguard-link-wrapper";
    anchor.parentNode.insertBefore(wrapper, anchor);
    wrapper.appendChild(anchor);
    wrapper.appendChild(badge);
  }
}

// ─── Message / Caption Scanning ───────────────────────────────────────────────

const TEXT_SCAN_SELECTORS = {
  instagram: [
    "div[data-testid='message-text-item']",
    "span[class*='_aa_c']",
    "div[class*='_a9zs']",
    "article div[class*='_a9zs']",
    "h1[class*='_aade']",
    "div[class*='_aacl']",
  ],
  facebook: [
    "div[data-testid='message_body']",
    "div[dir='auto']",
    "span[class*='x1lliihq']",
    "div[class*='userContent']",
  ],
  snapchat: [
    "p[class*='message']",
    "div[class*='snap']",
    "span[class*='caption']",
  ],
};

const scannedTextNodes = new WeakSet();

async function scanTextNode(node) {
  if (scannedTextNodes.has(node)) return;
  scannedTextNodes.add(node);

  const text = node.innerText || node.textContent || "";
  if (text.length < 10) return;

  const result = await checkUrl("", text);
  if (result.score < MIN_SCORE_TO_WARN) return;

  node.style.border = `2px solid ${result.level === "high" ? "#ef4444" : result.level === "medium" ? "#f97316" : "#eab308"}`;
  node.style.borderRadius = "6px";
  node.style.position = "relative";
  node.title = `⚠️ SocialGuard: ${result.reasons[0] || "Suspicious message content"}`;
}

function scanTextNodes() {
  const selectors = TEXT_SCAN_SELECTORS[PLATFORM] || [];
  for (const selector of selectors) {
    document.querySelectorAll(selector).forEach(scanTextNode);
  }
}

// ─── Login Form Detection ──────────────────────────────────────────────────────

const warnedForms = new WeakSet();

async function scanLoginForms() {
  const forms = document.querySelectorAll("form");
  for (const form of forms) {
    if (warnedForms.has(form)) continue;
    const hasPassword = form.querySelector("input[type='password']");
    const hasUsername = form.querySelector("input[type='text'], input[type='email'], input[name*='user'], input[name*='email']");
    if (!hasPassword || !hasUsername) continue;

    const result = await checkUrl(location.href, form.innerText);
    if (result.score < MIN_SCORE_TO_WARN) continue;

    warnedForms.add(form);

    const banner = document.createElement("div");
    banner.style.cssText = `
      background: #fef2f2;
      border: 2px solid #ef4444;
      border-radius: 8px;
      padding: 12px 16px;
      margin-bottom: 12px;
      font-family: -apple-system, sans-serif;
      font-size: 13px;
      color: #991b1b;
      display: flex;
      align-items: center;
      gap: 8px;
      z-index: 999999;
    `;
    banner.innerHTML = `<strong>⚠️ SocialGuard Warning:</strong> This login page may not be legitimate. Risk score: ${result.score}/100. ${result.reasons[0] || ""}`;
    form.insertBefore(banner, form.firstChild);

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      showWarning(
        { url: location.href, ...result },
        () => form.submit(),
        () => {}
      );
    });
  }
}

// ─── Scanning All Links ───────────────────────────────────────────────────────

function scanAllLinks() {
  document.querySelectorAll("a[href]").forEach(attachLinkListener);
}

// ─── Observer ─────────────────────────────────────────────────────────────────

let scanThrottle = null;

function scheduleFullScan() {
  if (scanThrottle) return;
  scanThrottle = setTimeout(() => {
    scanThrottle = null;
    scanAllLinks();
    scanTextNodes();
    scanLoginForms();
  }, 500);
}

const observer = new MutationObserver((mutations) => {
  let hasNewNodes = false;
  for (const mutation of mutations) {
    if (mutation.addedNodes.length > 0) {
      hasNewNodes = true;
      break;
    }
  }
  if (hasNewNodes) scheduleFullScan();
});

// ─── Init ──────────────────────────────────────────────────────────────────────

function init() {
  scanAllLinks();
  scanTextNodes();
  scanLoginForms();

  observer.observe(document.body, {
    childList: true,
    subtree: true,
  });

  // Handle SPA navigation (Instagram/Facebook are SPAs)
  let lastUrl = location.href;
  setInterval(() => {
    if (location.href !== lastUrl) {
      lastUrl = location.href;
      scheduleFullScan();
    }
  }, 1000);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
