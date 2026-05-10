/**
 * SocialGuard Detection Rules
 * Rule-based phishing detection engine for Instagram, Facebook, and Snapchat.
 */

export const OFFICIAL_DOMAINS = {
  instagram: [
    "instagram.com",
    "www.instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "static.cdninstagram.com",
  ],
  facebook: [
    "facebook.com",
    "www.facebook.com",
    "m.facebook.com",
    "fb.com",
    "fb.me",
    "fbcdn.net",
    "facebook.net",
    "messenger.com",
  ],
  snapchat: [
    "snapchat.com",
    "www.snapchat.com",
    "snap.com",
    "snapkit.com",
    "sc-cdn.net",
    "snapchat-corp.com",
  ],
};

export const ALL_OFFICIAL_DOMAINS = new Set([
  ...OFFICIAL_DOMAINS.instagram,
  ...OFFICIAL_DOMAINS.facebook,
  ...OFFICIAL_DOMAINS.snapchat,
  "google.com",
  "www.google.com",
  "apple.com",
  "www.apple.com",
  "microsoft.com",
  "www.microsoft.com",
  "amazon.com",
  "www.amazon.com",
  "youtube.com",
  "www.youtube.com",
  "twitter.com",
  "x.com",
  "linkedin.com",
  "github.com",
  "wikipedia.org",
]);

export const KNOWN_URL_SHORTENERS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "ow.ly",
  "is.gd",
  "buff.ly",
  "adf.ly",
  "short.link",
  "tiny.cc",
  "rb.gy",
  "cutt.ly",
  "shorturl.at",
  "clck.ru",
  "yourls.org",
  "s.id",
  "clickmeter.com",
  "smarturl.it",
  "shrtco.de",
  "t.me",
  "lnkd.in",
  "soo.gd",
  "bc.vc",
  "shorte.st",
  "linktr.ee",
]);

export const URGENCY_PATTERNS = [
  /\byour\s+account\s+(will\s+be\s+)?(suspended|deleted|disabled|banned|terminated|blocked)\b/i,
  /\bact\s+now\b/i,
  /\burgent(ly)?\b.*\bverif(y|ication)\b/i,
  /\bverif(y|ication)\b.*\burgent(ly)?\b/i,
  /\bimmediate(ly)?\s+(action|attention|verify|login|confirm)\b/i,
  /\b(click|tap|open)\s+immediately\b/i,
  /\baccount\s+(at\s+risk|compromised|hacked|under\s+review)\b/i,
  /\bunusual\s+(activity|login|sign.?in)\s+detected\b/i,
  /\byour\s+account\s+has\s+been\s+(flagged|restricted|limited)\b/i,
  /\bfinal\s+(warning|notice|chance)\b/i,
  /\bexpires?\s+in\s+\d+\s+(hour|minute|second|day)s?\b/i,
  /\blimited\s+time\b.*\b(offer|access|window)\b/i,
  /\baction\s+required\b/i,
  /\bsecurity\s+alert\b/i,
  /\bsuspicious\s+activity\b/i,
  /\byou\s+have\s+(won|been\s+selected|been\s+chosen)\b/i,
  /\bcongratulations?\b.*\bwinner\b/i,
  /\bclaim\s+your\s+(prize|reward|gift|account)\b/i,
];

export const PASSWORD_REQUEST_PATTERNS = [
  /\b(send|share|provide|give|enter)\s+(your\s+)?(password|pass\s?word|passwd|pin|otp)\b/i,
  /\b(your\s+)?(password|pass\s?word|passwd)\s+(is|was|has\s+been|expired)\b/i,
  /\benter\s+(your\s+)?(otp|one.?time.?(password|code)|verification\s+code)\b/i,
  /\bwe\s+need\s+your\s+password\b/i,
  /\bconfirm\s+your\s+password\b/i,
  /\b2fa\s+code\b/i,
  /\bauthentication\s+code\b.*\bshare\b/i,
  /\bshare\b.*\bauthentication\s+code\b/i,
  /\brecover\s+your\s+account\b.*\bsend\b/i,
];

export const IMPERSONATION_PATTERNS = [
  /\b(instagram|facebook|snapchat|meta|snap\s+inc\.?)\s+(official|support|help|security|team|staff|admin)\b/i,
  /\b(official|support|help|security|team|staff|admin)\s+(instagram|facebook|snapchat|meta|snap)\b/i,
  /\bwe\s+are\s+(from\s+)?(instagram|facebook|snapchat|meta)\b/i,
  /\b(instagram|facebook|snapchat|meta)\s+(customer\s+)?(care|service|helpdesk|representative)\b/i,
  /\bverified\s+(instagram|facebook|snapchat)\s+account\b/i,
  /\bblue\s+badge\b.*\bverif\b/i,
  /\b@?support_?(instagram|facebook|snapchat|meta)\b/i,
  /\b@?official_?(instagram|facebook|snapchat|meta)\b/i,
];

export const MALWARE_LINK_PATTERNS = [
  /\.(exe|msi|bat|cmd|vbs|js|jar|apk|dmg|pkg|deb|sh|ps1|scr|pif|com|reg)(\?.*)?$/i,
  /download.*free.*cracked/i,
  /free.*followers?/i,
  /get.*followers?.*free/i,
  /hack.*instagram/i,
  /insta.*hack/i,
  /facebook.*hack/i,
  /snap.*hack/i,
];

export const FAKE_LOGIN_PAGE_PATTERNS = [
  /instagram.*login/i,
  /facebook.*login/i,
  /snapchat.*login/i,
  /login.*instagram/i,
  /login.*facebook/i,
  /login.*snapchat/i,
  /ig.*signin/i,
  /fb.*signin/i,
];

export const TYPOSQUATTING_PATTERNS = [
  /inst[a4]gr[a4]m/i,
  /inst[a4]gr[a4][mn]/i,
  /f[a4]c[e3]b[o0][o0]k/i,
  /fac[e3]bo[o0]k/i,
  /sn[a4]pch[a4]t/i,
  /sn4pch4t/i,
  /m[e3]ta\.com/i,
];

export const PHISHING_SUBDOMAIN_PATTERNS = [
  /instagram\.[^com]/i,
  /facebook\.[^com]/i,
  /snapchat\.[^com]/i,
];

export const RISKY_TLD_PATTERNS = [
  /\.(tk|ml|ga|cf|gq|xyz|top|club|online|site|website|work|click|link|live|fun|icu|cam|ru|cn|pw|cc|info)$/i,
];

/**
 * Extract the effective hostname from a URL string.
 */
export function extractHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return null;
  }
}

/**
 * Check if a hostname is an official platform domain.
 */
export function isOfficialDomain(hostname) {
  if (!hostname) return false;
  if (ALL_OFFICIAL_DOMAINS.has(hostname)) return true;
  for (const domain of ALL_OFFICIAL_DOMAINS) {
    if (hostname === domain || hostname.endsWith("." + domain)) return true;
  }
  return false;
}

/**
 * Check if a URL uses a known URL shortener.
 */
export function isShortenerUrl(url) {
  const hostname = extractHostname(url);
  if (!hostname) return false;
  return KNOWN_URL_SHORTENERS.has(hostname);
}

/**
 * Score a URL for phishing risk. Returns a score 0-100 and reasons.
 */
export function scoreUrl(url) {
  if (!url || url.startsWith("javascript:") || url.startsWith("mailto:")) {
    return { score: 0, reasons: [], level: "safe" };
  }

  const reasons = [];
  let score = 0;

  let hostname;
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
    hostname = parsedUrl.hostname.toLowerCase();
  } catch {
    reasons.push("Malformed or unrecognizable URL");
    return { score: 85, reasons, level: "high" };
  }

  const hostNoWww = hostname.replace(/^www\./, "");

  if (parsedUrl.protocol === "http:") {
    score += 15;
    reasons.push("Unencrypted HTTP connection (not HTTPS)");
  }

  if (isOfficialDomain(hostNoWww)) {
    return { score: 0, reasons: [], level: "safe" };
  }

  if (KNOWN_URL_SHORTENERS.has(hostNoWww)) {
    score += 30;
    reasons.push("Shortened URL — destination is hidden and unverifiable");
  }

  for (const pattern of TYPOSQUATTING_PATTERNS) {
    if (pattern.test(hostNoWww)) {
      score += 50;
      reasons.push("Domain looks like a typosquatted social media site (e.g. 'inst4gram.com')");
      break;
    }
  }

  for (const pattern of FAKE_LOGIN_PAGE_PATTERNS) {
    if (pattern.test(hostNoWww) && !isOfficialDomain(hostNoWww)) {
      score += 45;
      reasons.push("URL appears to be a fake social media login page");
      break;
    }
  }

  if (
    (hostNoWww.includes("instagram") ||
      hostNoWww.includes("facebook") ||
      hostNoWww.includes("snapchat") ||
      hostNoWww.includes("meta") ||
      hostNoWww.includes("snap")) &&
    !isOfficialDomain(hostNoWww)
  ) {
    score += 55;
    reasons.push("URL contains a social media brand name but is not an official domain");
  }

  for (const pattern of RISKY_TLD_PATTERNS) {
    if (pattern.test(hostname)) {
      score += 20;
      reasons.push("Domain uses a top-level domain commonly associated with phishing sites");
      break;
    }
  }

  for (const pattern of MALWARE_LINK_PATTERNS) {
    if (pattern.test(url)) {
      score += 40;
      reasons.push("URL points to a potentially malicious file or free-follower scam");
      break;
    }
  }

  const paramStr = parsedUrl.search + parsedUrl.hash;
  if (/redirect|next|url|returnurl|continue|goto|dest|destination/i.test(paramStr)) {
    score += 10;
    reasons.push("URL contains redirect parameters that may chain to a phishing page");
  }

  if (hostname.split(".").length > 4) {
    score += 15;
    reasons.push("Unusually deep subdomain structure, often used to mask phishing pages");
  }

  if (/login|signin|verify|confirm|secure|account|update|recover/i.test(parsedUrl.pathname)) {
    score += 10;
    reasons.push("URL path contains credential-harvesting keywords");
  }

  score = Math.min(score, 100);

  let level = "safe";
  if (score >= 70) level = "high";
  else if (score >= 40) level = "medium";
  else if (score > 0) level = "low";

  return { score, reasons, level };
}

/**
 * Score message/caption text for phishing signals. Returns score and reasons.
 */
export function scoreText(text) {
  if (!text || text.trim().length === 0) {
    return { score: 0, reasons: [], level: "safe" };
  }

  const reasons = [];
  let score = 0;

  for (const pattern of URGENCY_PATTERNS) {
    if (pattern.test(text)) {
      score += 25;
      reasons.push("Message uses urgency language to pressure you into acting quickly");
      break;
    }
  }

  for (const pattern of PASSWORD_REQUEST_PATTERNS) {
    if (pattern.test(text)) {
      score += 60;
      reasons.push("Message is requesting your password, PIN, or OTP — legitimate platforms never ask for these");
      break;
    }
  }

  for (const pattern of IMPERSONATION_PATTERNS) {
    if (pattern.test(text)) {
      score += 45;
      reasons.push("Message appears to impersonate official Instagram, Facebook, or Snapchat support");
      break;
    }
  }

  score = Math.min(score, 100);

  let level = "safe";
  if (score >= 70) level = "high";
  else if (score >= 40) level = "medium";
  else if (score > 0) level = "low";

  return { score, reasons, level };
}

/**
 * Merge URL and text scores into a combined threat assessment.
 */
export function assessThreat(urlResult, textResult) {
  const combinedScore = Math.min(
    Math.round((urlResult.score * 0.6 + textResult.score * 0.4) +
      (urlResult.score > 0 && textResult.score > 0 ? 10 : 0)),
    100
  );
  const allReasons = [...urlResult.reasons, ...textResult.reasons];

  let level = "safe";
  if (combinedScore >= 70) level = "high";
  else if (combinedScore >= 40) level = "medium";
  else if (combinedScore > 0) level = "low";

  return { score: combinedScore, reasons: allReasons, level };
}
