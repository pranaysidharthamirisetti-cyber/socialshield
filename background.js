/**
 * SocialGuard Background Service Worker
 * Handles URL scoring, threat state, and allowlist management.
 */

import { scoreUrl, scoreText, assessThreat } from "./detection-rules.js";

const CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const urlCache = new Map(); // url -> { result, timestamp }

function getCachedScore(url) {
  const entry = urlCache.get(url);
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL_MS) {
    urlCache.delete(url);
    return null;
  }
  return entry.result;
}

function cacheScore(url, result) {
  if (urlCache.size > 1000) {
    const firstKey = urlCache.keys().next().value;
    urlCache.delete(firstKey);
  }
  urlCache.set(url, { result, timestamp: Date.now() });
}

async function getAllowlist() {
  const data = await chrome.storage.local.get("sg_allowlist");
  return new Set(data.sg_allowlist || []);
}

async function addToAllowlist(url) {
  const allowlist = await getAllowlist();
  try {
    const hostname = new URL(url).hostname;
    allowlist.add(hostname);
    await chrome.storage.local.set({ sg_allowlist: [...allowlist] });
  } catch {}
}

async function isAllowed(url) {
  try {
    const hostname = new URL(url).hostname;
    const allowlist = await getAllowlist();
    return allowlist.has(hostname) || allowlist.has(url);
  } catch {
    return false;
  }
}

async function getStats() {
  const data = await chrome.storage.local.get("sg_stats");
  return data.sg_stats || { blocked: 0, warned: 0, allowed: 0, totalScanned: 0 };
}

async function incrementStat(key) {
  const stats = await getStats();
  stats[key] = (stats[key] || 0) + 1;
  stats.totalScanned = (stats.totalScanned || 0) + 1;
  await chrome.storage.local.set({ sg_stats: stats });
}

async function checkUrl(url, contextText = "") {
  if (!url || url.startsWith("javascript:") || url.startsWith("mailto:") || url.startsWith("#")) {
    return { score: 0, reasons: [], level: "safe" };
  }

  const cached = getCachedScore(url + "|" + contextText);
  if (cached) return cached;

  if (await isAllowed(url)) {
    return { score: 0, reasons: ["You have marked this site as trusted"], level: "safe" };
  }

  const urlResult = scoreUrl(url);
  const textResult = scoreText(contextText);
  const combined = assessThreat(urlResult, textResult);

  cacheScore(url + "|" + contextText, combined);
  return combined;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === "CHECK_URL") {
    checkUrl(message.url, message.contextText || "")
      .then(async (result) => {
        await incrementStat("totalScanned");
        if (result.level === "high") await incrementStat("blocked");
        else if (result.level === "medium") await incrementStat("warned");
        sendResponse({ success: true, result });
      })
      .catch((err) => {
        sendResponse({ success: false, error: err.message });
      });
    return true; // keep channel open for async
  }

  if (message.type === "ALLOW_URL") {
    addToAllowlist(message.url)
      .then(() => sendResponse({ success: true }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }

  if (message.type === "GET_STATS") {
    getStats()
      .then((stats) => sendResponse({ success: true, stats }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }

  if (message.type === "GET_ALLOWLIST") {
    getAllowlist()
      .then((set) => sendResponse({ success: true, allowlist: [...set] }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }

  if (message.type === "CLEAR_ALLOWLIST") {
    chrome.storage.local.set({ sg_allowlist: [] })
      .then(() => sendResponse({ success: true }))
      .catch(() => sendResponse({ success: false }));
    return true;
  }
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({
    sg_allowlist: [],
    sg_stats: { blocked: 0, warned: 0, allowed: 0, totalScanned: 0 },
    sg_enabled: true,
  });
});
