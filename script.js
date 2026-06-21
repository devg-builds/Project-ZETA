const form = document.getElementById("targetForm");
const urlInput = document.getElementById("targetUrl");
const analyzeBtn = document.getElementById("analyzeBtn");
const noticeText = document.getElementById("noticeText");
const scanState = document.getElementById("scanState");
const elapsedTime = document.getElementById("elapsedTime");
const moduleCount = document.getElementById("moduleCount");
const progressBar = document.getElementById("progressBar");
const terminalLog = document.getElementById("terminalLog");
const reportPanel = document.getElementById("reportPanel");
const reportTarget = document.getElementById("reportTarget");
const verdictBadge = document.getElementById("verdictBadge");
const scoreRing = document.getElementById("scoreRing");
const scoreValue = document.getElementById("scoreValue");
const verdictTitle = document.getElementById("verdictTitle");
const verdictText = document.getElementById("verdictText");
const analystNote = document.getElementById("analystNote");
const metricGrid = document.getElementById("metricGrid");
const indicatorList = document.getElementById("indicatorList");
const recommendationList = document.getElementById("recommendationList");
const signalValue = document.getElementById("signalValue");
const noiseValue = document.getElementById("noiseValue");
const riskValue = document.getElementById("riskValue");
const canvas = document.getElementById("threatCanvas");
const ctx = canvas.getContext("2d");

const scanMessages = [
  "Initializing local Zeta analysis container...",
  "Normalizing target URL and extracting hostname...",
  "Building passive DNS fingerprint...",
  "Checking simulated SSL certificate markers...",
  "Querying local reputation cache...",
  "Comparing URL against phishing pattern rules...",
  "Reviewing redirect behavior and shortener indicators...",
  "Scanning script surface for suspicious payload traits...",
  "Evaluating malware signature heuristics...",
  "Inspecting form collection and mixed-content signals...",
  "Calculating risk-weighted confidence score...",
  "Assembling final analyst report..."
];

const riskyTlds = ["zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "rest", "cam"];
const suspiciousWords = ["login", "verify", "secure", "account", "update", "wallet", "gift", "claim", "bonus", "free", "signin", "support"];
const shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly"];

let activeTimers = [];
let animationRisk = 0.22;
let nodes = [];

form.addEventListener("submit", (event) => {
  event.preventDefault();
  const parsed = parseTarget(urlInput.value);

  if (!parsed) {
    showInputError("Enter a valid URL, for example https://example.com");
    return;
  }

  runScan(parsed);
});

function parseTarget(value) {
  const trimmed = value.trim();
  if (!trimmed) return null;

  const withProtocol = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;

  try {
    const parsed = new URL(withProtocol);
    if (!parsed.hostname.includes(".")) return null;
    if (!["http:", "https:"].includes(parsed.protocol)) return null;
    return parsed;
  } catch {
    return null;
  }
}

function runScan(target) {
  clearTimers();
  resetScan();

  const profile = buildRiskProfile(target);
  const startedAt = Date.now();
  const totalDuration = 3800 + (profile.seed % 900);
  const logInterval = totalDuration / scanMessages.length;

  analyzeBtn.disabled = true;
  scanState.textContent = "Running";
  noticeText.classList.remove("is-error");
  noticeText.textContent = "Simulated modules are running locally in your browser.";
  terminalLog.textContent = "";
  reportPanel.classList.add("is-hidden");
  animationRisk = Math.max(0.2, (100 - profile.score) / 100);
  riskValue.textContent = "SCANNING";

  const elapsedTimer = setInterval(() => {
    const elapsed = (Date.now() - startedAt) / 1000;
    elapsedTime.textContent = `${elapsed.toFixed(1).padStart(4, "0")}s`;
  }, 100);
  activeTimers.push(elapsedTimer);

  scanMessages.forEach((message, index) => {
    const timer = setTimeout(() => {
      appendTerminalLine(message, index, target.hostname);
      const percent = Math.round(((index + 1) / scanMessages.length) * 100);
      progressBar.style.width = `${percent}%`;
      moduleCount.textContent = `${index + 1} / ${scanMessages.length}`;
    }, index * logInterval);
    activeTimers.push(timer);
  });

  const finalTimer = setTimeout(() => {
    clearInterval(elapsedTimer);
    elapsedTime.textContent = `${(totalDuration / 1000).toFixed(1).padStart(4, "0")}s`;
    progressBar.style.width = "100%";
    scanState.textContent = "Complete";
    analyzeBtn.disabled = false;
    appendTerminalLine("Report complete. Rendering dashboard.", scanMessages.length, target.hostname);
    renderReport(target, profile);
  }, totalDuration);
  activeTimers.push(finalTimer);
}

function resetScan() {
  progressBar.style.width = "0%";
  elapsedTime.textContent = "00.0s";
  moduleCount.textContent = `0 / ${scanMessages.length}`;
  scanState.textContent = "Idle";
  metricGrid.innerHTML = "";
  indicatorList.innerHTML = "";
  recommendationList.innerHTML = "";
}

function showInputError(message) {
  noticeText.classList.add("is-error");
  noticeText.textContent = message;
  scanState.textContent = "Input Error";
  progressBar.style.width = "0%";
}

function appendTerminalLine(message, index, hostname) {
  const stamp = new Date().toLocaleTimeString([], { hour12: false });
  const moduleId = String(index + 1).padStart(2, "0");
  terminalLog.textContent += `[${stamp}] [module-${moduleId}] ${message} [${hostname}]\n`;
  terminalLog.scrollTop = terminalLog.scrollHeight;
}

function clearTimers() {
  activeTimers.forEach((timer) => clearTimeout(timer));
  activeTimers = [];
}

function buildRiskProfile(target) {
  const hostname = target.hostname.toLowerCase();
  const fullTarget = target.href.toLowerCase();
  const seed = hashString(fullTarget);
  const tld = hostname.split(".").pop();
  const hasRiskyTld = riskyTlds.includes(tld);
  const keywordHits = suspiciousWords.filter((word) => fullTarget.includes(word));
  const isShortener = shorteners.includes(hostname.replace(/^www\./, ""));
  const hasManyHyphens = (hostname.match(/-/g) || []).length >= 2;
  const hasLongHost = hostname.length > 28;
  const usesHttp = target.protocol === "http:";

  let score = 94;
  score -= seed % 14;
  if (usesHttp) score -= 18;
  if (hasRiskyTld) score -= 18;
  if (keywordHits.length) score -= Math.min(24, keywordHits.length * 8);
  if (isShortener) score -= 15;
  if (hasManyHyphens) score -= 8;
  if (hasLongHost) score -= 6;
  if (/\d{4,}/.test(hostname)) score -= 7;
  score = clamp(score, 18, 99);

  const flaggedCountTarget = score < 55 ? 5 : score < 72 ? 3 : score < 84 ? 1 : 0;
  const metrics = buildMetrics({
    seed,
    score,
    usesHttp,
    hasRiskyTld,
    keywordHits,
    isShortener,
    hasManyHyphens,
    hasLongHost,
    hostname,
    flaggedCountTarget
  });

  const flaggedCount = metrics.filter((metric) => metric.status === "FLAGGED").length;
  const finalScore = clamp(score - Math.max(0, flaggedCount - flaggedCountTarget) * 3, 12, 99);

  return {
    seed,
    score: finalScore,
    status: finalScore >= 75 && flaggedCount <= 1 ? "CLEAN" : "FLAGGED",
    metrics,
    indicators: buildIndicators(target, keywordHits, hasRiskyTld, isShortener, hasManyHyphens, hasLongHost, usesHttp),
    recommendations: buildRecommendations(finalScore, usesHttp, hasRiskyTld, keywordHits, isShortener),
    keywordHits
  };
}

function buildMetrics(context) {
  const {
    seed,
    score,
    usesHttp,
    hasRiskyTld,
    keywordHits,
    isShortener,
    hasManyHyphens,
    hasLongHost,
    hostname,
    flaggedCountTarget
  } = context;

  const metricDefinitions = [
    {
      title: "SSL Certificate Status",
      flagged: usesHttp,
      cleanDetail: "HTTPS-style transport was detected in the submitted target.",
      flaggedDetail: "HTTP target submitted; encryption signals are treated as weak."
    },
    {
      title: "Domain Reputation",
      flagged: hasRiskyTld || score < 64,
      cleanDetail: "No high-risk domain pattern was triggered by the simulator.",
      flaggedDetail: "Domain traits matched elevated-risk reputation heuristics."
    },
    {
      title: "Malware Signature Scan",
      flagged: seededChance(seed, 3, flaggedCountTarget),
      cleanDetail: "No simulated malware payload signature matched.",
      flaggedDetail: "Payload-like traits matched a simulated malware signature."
    },
    {
      title: "Phishing Database Check",
      flagged: keywordHits.length > 1 || seededChance(seed, 7, flaggedCountTarget),
      cleanDetail: "No simulated phishing database pattern matched.",
      flaggedDetail: "URL language resembles known credential-theft lures."
    },
    {
      title: "Redirect Chain Review",
      flagged: isShortener || seededChance(seed, 11, flaggedCountTarget - 1),
      cleanDetail: "Redirect behavior appears low risk in this local model.",
      flaggedDetail: "Shortener or redirect-style behavior increased uncertainty."
    },
    {
      title: "Script Behavior Scan",
      flagged: seededChance(seed, 17, flaggedCountTarget),
      cleanDetail: "Client-side script traits remained within normal bounds.",
      flaggedDetail: "Script traits resembled obfuscation or forced navigation."
    },
    {
      title: "Mixed Content Audit",
      flagged: usesHttp || seededChance(seed, 23, flaggedCountTarget - 2),
      cleanDetail: "No mixed-content warning was produced by the simulator.",
      flaggedDetail: "Insecure transport patterns were found in the simulated audit."
    },
    {
      title: "DNS Age Heuristic",
      flagged: hasLongHost || seededChance(seed, 29, flaggedCountTarget - 1),
      cleanDetail: "Domain age heuristic appears stable.",
      flaggedDetail: "Domain naming pattern looks young or disposable."
    },
    {
      title: "Blacklist Cross-Check",
      flagged: seededChance(seed, 31, flaggedCountTarget),
      cleanDetail: "No local blacklist indicator was triggered.",
      flaggedDetail: "A simulated blocklist correlation was triggered."
    },
    {
      title: "Form Security Review",
      flagged: keywordHits.includes("login") || keywordHits.includes("signin") || seededChance(seed, 37, flaggedCountTarget - 1),
      cleanDetail: "No suspicious form-collection pattern was detected.",
      flaggedDetail: "Credential-collection wording increased phishing risk."
    },
    {
      title: "Hostname Structure",
      flagged: hasManyHyphens || /\d{4,}/.test(hostname),
      cleanDetail: "Hostname structure looks ordinary.",
      flaggedDetail: "Hostname contains unusual separators or long number runs."
    },
    {
      title: "Content Security Policy",
      flagged: seededChance(seed, 41, flaggedCountTarget - 2),
      cleanDetail: "Policy posture appears acceptable in the simulated model.",
      flaggedDetail: "Policy posture was treated as incomplete or weak."
    }
  ];

  return metricDefinitions.map((metric) => {
    const isFlagged = Boolean(metric.flagged);
    return {
      title: metric.title,
      status: isFlagged ? "FLAGGED" : "CLEAN",
      detail: isFlagged ? metric.flaggedDetail : metric.cleanDetail
    };
  });
}

function seededChance(seed, salt, pressure) {
  if (pressure <= 0) return false;
  const roll = (seed * salt + salt * 97) % 100;
  return roll < pressure * 18;
}

function buildIndicators(target, keywordHits, hasRiskyTld, isShortener, hasManyHyphens, hasLongHost, usesHttp) {
  const indicators = [
    `Hostname parsed as ${target.hostname}`,
    `Protocol submitted as ${target.protocol.replace(":", "").toUpperCase()}`,
    "Scan completed inside the browser with simulated intelligence sources"
  ];

  if (usesHttp) indicators.push("Transport layer was marked as weaker because HTTP was used");
  if (hasRiskyTld) indicators.push("Top-level domain matched a higher-risk training rule");
  if (keywordHits.length) indicators.push(`Suspicious keyword hits: ${keywordHits.join(", ")}`);
  if (isShortener) indicators.push("Known URL-shortener pattern detected");
  if (hasManyHyphens) indicators.push("Multiple hyphens found in hostname");
  if (hasLongHost) indicators.push("Long hostname increased uncertainty");

  return indicators;
}

function buildRecommendations(score, usesHttp, hasRiskyTld, keywordHits, isShortener) {
  const recommendations = [
    "Confirm the result with real tools such as VirusTotal, urlscan.io, browser developer tools, and certificate inspection.",
    "Avoid entering passwords, payment data, recovery phrases, or private information until trust is verified."
  ];

  if (score < 75) recommendations.push("Treat the target as suspicious until a human analyst reviews it.");
  if (usesHttp) recommendations.push("Prefer HTTPS and verify the certificate chain before interacting with the site.");
  if (hasRiskyTld || isShortener) recommendations.push("Resolve redirects and inspect the final destination before opening it on a primary device.");
  if (keywordHits.length) recommendations.push("Be cautious with login, wallet, prize, account, or urgent verification language.");
  if (score >= 75) recommendations.push("Even clean simulated results should be treated as educational, not as a real security guarantee.");

  return recommendations;
}

function renderReport(target, profile) {
  const clean = profile.status === "CLEAN";
  reportPanel.classList.remove("is-hidden");
  reportTarget.textContent = target.href;
  verdictBadge.textContent = profile.status;
  verdictBadge.className = `verdict-badge ${clean ? "clean" : "flagged"}`;
  scoreRing.className = `score-ring ${clean ? "" : "flagged"}`;
  scoreRing.style.setProperty("--score", profile.score);
  scoreValue.textContent = profile.score;
  verdictTitle.textContent = clean ? "No Major Simulated Threats Found" : "Simulated Risk Indicators Found";
  verdictText.textContent = clean
    ? "Project Zeta's local model rated this URL as low risk across the selected training checks."
    : "Project Zeta's local model found patterns that deserve caution and manual verification.";
  analystNote.textContent = clean
    ? "The target looks stable in this simulation, but real safety still requires live intelligence, reputation sources, and careful browsing habits."
    : "The target triggered one or more high-signal heuristics. Do not submit credentials or sensitive data until verified with real security tools.";

  metricGrid.innerHTML = profile.metrics.map((metric) => {
    const className = metric.status === "CLEAN" ? "clean" : "flagged";
    return `
      <article class="metric-card ${className}">
        <h3>${escapeHtml(metric.title)}</h3>
        <span class="metric-status ${className}">${metric.status}</span>
        <p>${escapeHtml(metric.detail)}</p>
      </article>
    `;
  }).join("");

  indicatorList.innerHTML = profile.indicators.map((item) => `<li>${escapeHtml(item)}</li>`).join("");
  recommendationList.innerHTML = profile.recommendations.map((item) => `<li>${escapeHtml(item)}</li>`).join("");

  riskValue.textContent = profile.status;
  riskValue.style.color = clean ? "var(--blue)" : "var(--red)";
  reportPanel.scrollIntoView({ behavior: "smooth", block: "start" });
}

function hashString(value) {
  let hash = 0;
  for (let index = 0; index < value.length; index += 1) {
    hash = ((hash << 5) - hash + value.charCodeAt(index)) | 0;
  }
  return Math.abs(hash);
}

function clamp(value, min, max) {
  return Math.min(Math.max(value, min), max);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function setupCanvas() {
  const rect = canvas.getBoundingClientRect();
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.floor(rect.width * ratio);
  canvas.height = Math.floor(rect.height * ratio);
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);

  const count = Math.max(18, Math.floor(rect.width / 18));
  nodes = Array.from({ length: count }, (_, index) => ({
    x: Math.random() * rect.width,
    y: Math.random() * rect.height,
    vx: (Math.random() - 0.5) * 0.45,
    vy: (Math.random() - 0.5) * 0.45,
    r: index % 7 === 0 ? 2.7 : 1.8
  }));
}

function drawCanvas() {
  const rect = canvas.getBoundingClientRect();
  ctx.clearRect(0, 0, rect.width, rect.height);
  ctx.fillStyle = "#05070b";
  ctx.fillRect(0, 0, rect.width, rect.height);

  ctx.strokeStyle = "rgba(42, 168, 255, 0.08)";
  ctx.lineWidth = 1;
  for (let x = 0; x < rect.width; x += 36) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, rect.height);
    ctx.stroke();
  }
  for (let y = 0; y < rect.height; y += 36) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(rect.width, y);
    ctx.stroke();
  }

  nodes.forEach((node) => {
    node.x += node.vx * (1 + animationRisk);
    node.y += node.vy * (1 + animationRisk);

    if (node.x < 0 || node.x > rect.width) node.vx *= -1;
    if (node.y < 0 || node.y > rect.height) node.vy *= -1;
  });

  for (let a = 0; a < nodes.length; a += 1) {
    for (let b = a + 1; b < nodes.length; b += 1) {
      const first = nodes[a];
      const second = nodes[b];
      const distance = Math.hypot(first.x - second.x, first.y - second.y);
      if (distance < 115) {
        const danger = animationRisk > 0.45 && (a + b) % 6 === 0;
        ctx.strokeStyle = danger ? "rgba(255, 52, 79, 0.34)" : `rgba(42, 168, 255, ${0.24 - distance / 580})`;
        ctx.beginPath();
        ctx.moveTo(first.x, first.y);
        ctx.lineTo(second.x, second.y);
        ctx.stroke();
      }
    }
  }

  nodes.forEach((node, index) => {
    const danger = animationRisk > 0.45 && index % 7 === 0;
    ctx.fillStyle = danger ? "#ff344f" : "#2aa8ff";
    ctx.shadowColor = danger ? "#ff344f" : "#2aa8ff";
    ctx.shadowBlur = danger ? 18 : 12;
    ctx.beginPath();
    ctx.arc(node.x, node.y, node.r, 0, Math.PI * 2);
    ctx.fill();
  });

  ctx.shadowBlur = 0;
  const time = Date.now() / 1000;
  signalValue.textContent = (Math.sin(time) * 0.18 + 0.76 + animationRisk * 0.12).toFixed(2);
  noiseValue.textContent = (Math.cos(time * 0.8) * 0.12 + animationRisk).toFixed(2);

  requestAnimationFrame(drawCanvas);
}

window.addEventListener("resize", setupCanvas);
setupCanvas();
drawCanvas();
