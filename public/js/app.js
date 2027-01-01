// Decepta frontend (UI v2).
// SECURITY RULE: everything shown on the page is built with createElement +
// textContent, NEVER innerHTML, so text a user pastes can never run as code (XSS).

// ---------- Settings ----------

// Which backend to use:
// - opened from this computer: the local backend
// - on Vercel: the API on the same site, under /api
// - anywhere else (Firebase): the live Render backend
const IS_LOCAL =
  location.hostname === "127.0.0.1" || location.hostname === "localhost";
const ON_VERCEL = location.hostname.endsWith(".vercel.app");
const API = IS_LOCAL
  ? "http://127.0.0.1:8000"
  : ON_VERCEL
    ? "/api"
    : "https://decepta-api.onrender.com";

// The link put in shared results: the site the person is using.
const SITE_URL = IS_LOCAL ? "https://decepta-8aaa2.web.app" : location.origin;

// If the server hasn't answered after this long, explain that it is waking up
// (Render's free tier sleeps when idle and can take up to a minute to wake).
const WAKE_MESSAGE_DELAY_MS = 4000;

const LEVEL_CLASS = {
  "Low risk": "low",
  Caution: "caution",
  Suspicious: "suspicious",
  "High risk": "high",
};

// Same thresholds as LEVELS in backend/app/analyzers/url_analyzer.py
const SCALE_STOPS = [
  { at: 0, name: "LOW" },
  { at: 15, name: "CAUTION" },
  { at: 35, name: "SUSPICIOUS" },
  { at: 60, name: "HIGH" },
];

const MODES = {
  message: {
    label: "Paste the message you received",
    placeholder: "Paste an SMS, WhatsApp message or email...",
    maxLength: 5000,
    examples: [
      {
        name: "Fake bank alert",
        text: "Dear Customer, your account will be blocked within 24 hours. Verify your BVN immediately at http://gtbank-secure-verify.top/login to avoid suspension.",
      },
      {
        name: "Sent by mistake",
        text: "Good evening, I sent 50,000 naira to your account by mistake. Please kindly refund the money, it is my school fees. God bless you.",
      },
      {
        name: "Job offer scam",
        text: "Congratulations! You have been shortlisted for the Shoprite job. Pay the training fee of N7,500 to confirm your slot. Act now, slots are limited.",
      },
      {
        name: "Real OTP warning",
        text: "GTBank: Never share your OTP with anyone. GTBank staff will never ask for your OTP or PIN.",
      },
    ],
  },
  link: {
    label: "Paste the link (web address)",
    placeholder: "Paste a link, e.g. http://secure-gtbank-login.xyz/verify",
    maxLength: 2048,
    examples: [
      { name: "Fake bank link", text: "http://secure-gtbank-login.xyz/verify" },
      { name: "Real bank website", text: "https://www.gtbank.com" },
    ],
  },
};

// ---------- Page elements ----------

const input = document.getElementById("input");
const inputLabel = document.getElementById("input-label");
const count = document.getElementById("count");
const examplesBox = document.getElementById("examples");
const checkBtn = document.getElementById("check-btn");
const pasteBtn = document.getElementById("paste-btn");
const clearBtn = document.getElementById("clear-btn");
const statusBox = document.getElementById("status");
const errorBox = document.getElementById("error");
const resultBox = document.getElementById("result");
const tabs = document.querySelectorAll(".tab");
const apiStatus = document.getElementById("api-status");
const apiStatusText = document.getElementById("api-status-text");

let mode = "message";

// ---------- Small helpers ----------

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function svgEl(tag, attrs) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

function button(className, text, onClick) {
  const node = el("button", className, text);
  node.type = "button";
  if (onClick) node.addEventListener("click", onClick);
  return node;
}

// A "link" is one piece of text with no spaces that looks like a web address.
function looksLikeLink(text) {
  return (
    !/\s/.test(text) &&
    (/^https?:\/\//i.test(text) || /^[\w-]+(\.[\w-]+)+/.test(text))
  );
}

function countLinks(text) {
  return (text.match(/(https?:\/\/|www\.)[^\s]+/gi) || []).length;
}

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

// ---------- Tabs (Message / Link) ----------

function setMode(newMode) {
  mode = newMode;
  const config = MODES[mode];
  for (const tab of tabs) {
    tab.setAttribute("aria-selected", String(tab.dataset.mode === mode));
  }
  inputLabel.textContent = config.label;
  input.placeholder = config.placeholder;
  input.maxLength = config.maxLength;
  updateCount();

  examplesBox.replaceChildren();
  config.examples.forEach((example, i) => {
    if (i > 0) examplesBox.append(el("span", "sample-sep", "·"));
    examplesBox.append(
      button(null, example.name, () => {
        input.value = example.text;
        updateCount();
        input.focus();
      }),
    );
  });
}

function updateCount() {
  const chars = input.value.length;
  let text = chars + " chars";
  if (mode === "message") {
    const links = countLinks(input.value);
    if (links > 0) text += " · " + links + " link" + (links === 1 ? "" : "s") + " detected";
  }
  count.textContent = text;
}

for (const tab of tabs) {
  tab.addEventListener("click", () => setMode(tab.dataset.mode));
}

input.addEventListener("input", updateCount);

clearBtn.addEventListener("click", () => {
  input.value = "";
  updateCount();
  resultBox.hidden = true;
  errorBox.hidden = true;
  input.focus();
});

// Reading the clipboard needs browser support and the user's permission.
// If it isn't available, hide the Paste button rather than show a broken one.
if (navigator.clipboard && navigator.clipboard.readText) {
  pasteBtn.addEventListener("click", async () => {
    try {
      input.value = (await navigator.clipboard.readText()).slice(0, MODES[mode].maxLength);
      updateCount();
    } catch {
      showError("Your browser blocked pasting. Long-press the box and choose Paste.");
    }
  });
} else {
  pasteBtn.hidden = true;
}

// ---------- Server status (also wakes the server early) ----------

function setApiStatus(state, text) {
  apiStatus.dataset.state = state;
  apiStatusText.textContent = text;
}

// Pinging the server as soon as the page opens starts waking Render up
// while the user is still pasting, so their first scan is faster.
async function pingServer() {
  const wakingTimer = setTimeout(() => setApiStatus("waking", "Waking server"), 2500);
  try {
    const response = await fetch(API + "/", { method: "GET" });
    if (response.ok) setApiStatus("online", "Engine online");
    else setApiStatus("offline", "Engine offline");
  } catch {
    setApiStatus("offline", "Engine offline");
  } finally {
    clearTimeout(wakingTimer);
  }
}

// ---------- Clue helpers ----------

// Which part of the input a clue is about (content, sender, links or
// context). The backend sends it; the fallback covers older responses.
function categoryOf(finding) {
  if (finding.category) return finding.category.toUpperCase();
  return mode === "link" || finding.title.startsWith("Link: ") ? "LINKS" : "CONTENT";
}

function severityName(finding) {
  return finding.severity || (finding.points >= 25 ? "high" : finding.points > 0 ? "medium" : "info");
}

// Colour of the weight badge follows the clue's severity.
function weightClass(finding) {
  if (finding.points < 0) return "w-offset";
  return { high: "w-high", medium: "w-mid", low: "w-low" }[severityName(finding)] || "w-link";
}

// Link clues inside a message show "link": their points are counted once,
// through the worst link's score. Negative points reduce the score.
function weightText(finding) {
  if (finding.points > 0) return "+" + finding.points;
  if (finding.points < 0) return "−" + Math.abs(finding.points);
  if (finding.severity === "info") return "info";
  return finding.category === "links" || finding.title.startsWith("Link: ") ? "link" : "info";
}

// Information-only clues (like "we can't see this link") aren't warnings.
function isWarning(finding) {
  if (finding.severity === "info") return false;
  return finding.points > 0 || (finding.points === 0 && categoryOf(finding) === "LINKS");
}

// Highlight colour: high-severity evidence violet, the rest amber.
function severityOf(finding) {
  return severityName(finding) === "high" ? "high" : "mid";
}

// ---------- Highlighting suspicious words ----------

// Find every place a matched phrase appears in the text, merge overlaps
// (keeping the more serious colour), and return sorted ranges.
function highlightRanges(text, findings) {
  const lower = text.toLowerCase();
  const ranges = [];
  for (const f of findings) {
    const severity = severityOf(f);
    for (const phrase of f.matched_phrases || []) {
      const needle = phrase.toLowerCase();
      if (!needle) continue;
      let start = lower.indexOf(needle);
      while (start !== -1) {
        ranges.push({ start, end: start + needle.length, severity });
        start = lower.indexOf(needle, start + needle.length);
      }
    }
  }
  ranges.sort((a, b) => a.start - b.start);

  const merged = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r.start <= last.end) {
      last.end = Math.max(last.end, r.end);
      if (r.severity === "high") last.severity = "high";
    } else {
      merged.push({ ...r });
    }
  }
  return merged;
}

function buildAnnotated(text, findings) {
  const box = el("p", "annotated");
  let cursor = 0;
  for (const r of highlightRanges(text, findings)) {
    box.append(document.createTextNode(text.slice(cursor, r.start)));
    box.append(el("mark", "hl-" + r.severity, text.slice(r.start, r.end)));
    cursor = r.end;
  }
  box.append(document.createTextNode(text.slice(cursor)));
  return box;
}

// ---------- Result building blocks ----------

function panelWithHead(title, note) {
  const panel = el("div", "panel");
  const head = el("div", "panel-head");
  head.append(el("h3", null, title));
  if (note) head.append(typeof note === "string" ? el("span", "panel-note", note) : note);
  panel.append(head);
  return panel;
}

function buildRing(score) {
  const radius = 50;
  const circumference = 2 * Math.PI * radius;

  const ring = el("div", "ring");
  const svg = svgEl("svg", { viewBox: "0 0 120 120", "aria-hidden": "true" });
  svg.append(svgEl("circle", { class: "ring-track", cx: 60, cy: 60, r: radius }));
  const fill = svgEl("circle", {
    class: "ring-fill",
    cx: 60,
    cy: 60,
    r: radius,
    "stroke-dasharray": circumference,
    "stroke-dashoffset": circumference, // start empty, then animate
  });
  svg.append(fill);

  const num = el("span", "ring-num", "0");
  const label = el("div", "ring-label");
  label.append(num, el("span", "ring-max", "/ 100 RISK"));
  ring.append(svg, label);

  // Fill the ring and count the number up together.
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const duration = reduceMotion ? 0 : 700;
  const startTime = performance.now();
  function tick(now) {
    const progress = duration ? Math.min(1, (now - startTime) / duration) : 1;
    num.textContent = String(Math.round(score * progress));
    if (progress < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(() => {
    fill.setAttribute("stroke-dashoffset", circumference * (1 - score / 100));
    requestAnimationFrame(tick);
  });
  return ring;
}

function buildVerdict(data) {
  const panel = el("div", "panel panel-pad verdict");
  panel.append(el("span", "label", "Verdict"));

  const top = el("div", "verdict-top");
  const words = el("div");
  const clues = data.findings.filter(isWarning).length;
  words.append(
    el("p", "verdict-level", data.risk_level),
    el("p", "verdict-sub", clues === 0 ? "No clues found" : clues + " clue" + (clues === 1 ? "" : "s") + " found"),
    el("span", "tag tag-level", "Score " + data.risk_score + "/100"),
  );
  top.append(buildRing(data.risk_score), words);
  panel.append(top);

  panel.append(el("p", "verdict-summary", data.summary));

  const advice = el("div", "advice");
  advice.append(el("strong", null, "What to do"), document.createTextNode(data.recommended_action));
  panel.append(advice);
  return panel;
}

function buildScale(score) {
  const panel = el("div", "panel panel-pad");
  panel.append(el("span", "label", "Risk scale"));

  const bar = el("div", "scale-bar");
  for (const seg of ["low", "caution", "suspicious", "high"]) bar.append(el("span", "seg-" + seg));
  const marker = el("span", "scale-marker");
  marker.style.left = Math.min(100, Math.max(0, score)) + "%";
  bar.append(marker);

  // Each name sits in the middle of its own coloured section, so the
  // labels never overlap. The exact thresholds show on hover.
  const labels = el("div", "scale-labels");
  SCALE_STOPS.forEach((stop, i) => {
    const end = i + 1 < SCALE_STOPS.length ? SCALE_STOPS[i + 1].at : 100;
    const label = el("span", null, stop.name);
    label.style.left = (stop.at + end) / 2 + "%";
    label.title = "Score " + stop.at + " to " + (end === 100 ? 100 : end - 1);
    labels.append(label);
  });

  panel.append(bar, labels);
  return panel;
}

function buildClues(findings) {
  const categories = [...new Set(findings.map(categoryOf))];

  const filters = el("div", "filters");
  const panel = panelWithHead("Clues found · " + findings.length, filters);

  if (findings.length === 0) {
    panel.append(el("p", "empty", "We didn't find any of the warning signs we check for. That is not a guarantee: stay alert if you're asked for money or personal details."));
    return panel;
  }

  const rows = [];
  // Biggest clues first, like the spec: the strongest evidence leads.
  const sorted = [...findings].sort((a, b) => b.points - a.points);
  sorted.forEach((f, i) => {
    const row = el("div", "clue");
    row.dataset.category = categoryOf(f);
    row.style.animationDelay = i * 40 + "ms";

    const head = el("div", "clue-head");
    const label = severityName(f) === "info" ? row.dataset.category : severityName(f).toUpperCase() + " · " + row.dataset.category;
    head.append(el("span", "clue-title", f.title.replace(/^Link: /, "")), el("span", "clue-cat", label));

    const body = el("div");
    body.append(head, el("p", "clue-why", f.why_it_matters));
    const evidence = (f.matched_phrases || []).length
      ? f.matched_phrases.map((p) => '"' + p + '"').join("  ·  ")
      : f.technical_detail;
    body.append(el("span", "clue-evidence", evidence));

    row.append(el("span", "clue-weight " + weightClass(f), weightText(f)), body);
    rows.push(row);
    panel.append(row);
  });

  // Filter buttons: All + one per category present in this result.
  const filterButtons = [];
  for (const name of ["ALL", ...categories]) {
    const b = button("filter", name === "ALL" ? "All" : name[0] + name.slice(1).toLowerCase(), () => {
      for (const other of filterButtons) other.setAttribute("aria-pressed", String(other === b));
      for (const row of rows) row.hidden = name !== "ALL" && row.dataset.category !== name;
    });
    b.setAttribute("aria-pressed", String(name === "ALL"));
    filterButtons.push(b);
    filters.append(b);
  }
  return panel;
}

function buildAnnotatedPanel(text, findings) {
  const panel = panelWithHead("Annotated message", "safe render · links not opened");
  panel.append(buildAnnotated(text, findings));
  const legend = el("div", "legend");
  const high = el("span");
  high.append(el("i", "k-high"), document.createTextNode("high-risk token"));
  const mid = el("span");
  mid.append(el("i", "k-mid"), document.createTextNode("medium-risk phrase"));
  legend.append(high, mid);
  panel.append(legend);
  return panel;
}

// Break a link into its parts so users can see where it really goes.
// This only reads the text: the link is never opened.
function buildLinkPanel(text) {
  const panel = panelWithHead("Link breakdown", "parsed locally · not opened");
  let url;
  try {
    url = new URL(/^https?:\/\//i.test(text) ? text : "http://" + text);
  } catch {
    panel.append(el("p", "empty", "This doesn't look like a valid web address."));
    return panel;
  }
  const host = url.hostname;
  const rows = [
    ["Protocol", url.protocol === "https:" ? "https (encrypted)" : url.protocol.replace(":", "") + " (not encrypted)"],
    ["Real domain", host],
    ["Website ending", "." + host.split(".").pop()],
    ["Path", url.pathname + url.search || "/"],
    ["Length", text.length + " characters"],
  ];
  for (const [key, value] of rows) {
    const row = el("div", "kv");
    row.append(el("span", null, key), el("span", null, value));
    panel.append(row);
  }
  return panel;
}

function buildTech(data) {
  const panel = el("details", "panel tech");
  panel.append(el("summary", null, "Technical details"));
  const body = el("div", "tech-body");
  body.append(el("p", "tech-line", "risk_score=" + data.risk_score + "  risk_level=\"" + data.risk_level + "\"  findings=" + data.findings.length));
  for (const f of data.findings) {
    body.append(el("span", "tech-line", weightText(f) + "  " + f.title), el("code", null, f.technical_detail));
  }
  panel.append(body);
  return panel;
}

// The text people copy or send on WhatsApp. It does NOT include the
// message they pasted, only Decepta's verdict, so nothing private leaks.
function shareText(data) {
  const lines = [
    "Decepta scam check: " + data.risk_level + " (" + data.risk_score + "/100)",
    data.summary,
  ];
  const warnings = data.findings.filter(isWarning);
  if (warnings.length > 0) {
    lines.push("", "Clues:");
    for (const f of warnings.slice(0, 5)) lines.push("- " + f.title.replace(/^Link: /, ""));
  }
  lines.push("", "Advice: " + data.recommended_action, "", "Check suspicious messages free: " + SITE_URL);
  return lines.join("\n");
}

function buildResultBar(data) {
  const bar = el("div", "result-bar");

  const crumbs = el("div", "crumbs");
  const time = new Date().toLocaleString("en-GB", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
  });
  crumbs.append(
    el("span", null, "scan /"),
    el("span", "chip-tag", mode === "link" ? "LINK" : "MESSAGE"),
    el("span", "chip-tag", "rule engine"),
    el("span", null, time),
  );

  const actions = el("div", "result-actions");
  const copyBtn = button("btn btn-secondary", "Copy result", async () => {
    try {
      await navigator.clipboard.writeText(shareText(data));
      copyBtn.textContent = "Copied ✓";
    } catch {
      copyBtn.textContent = "Couldn't copy";
    }
    setTimeout(() => (copyBtn.textContent = "Copy result"), 2000);
  });
  const whatsapp = el("a", "btn btn-secondary", "Share on WhatsApp");
  whatsapp.href = "https://wa.me/?text=" + encodeURIComponent(shareText(data));
  whatsapp.target = "_blank";
  whatsapp.rel = "noopener noreferrer";
  const again = button("btn btn-primary", "Scan another", () => {
    input.value = "";
    updateCount();
    resultBox.hidden = true;
    document.getElementById("scan").scrollIntoView({ behavior: "smooth" });
    input.focus({ preventScroll: true });
  });
  actions.append(copyBtn, whatsapp, again);

  bar.append(crumbs, actions);
  return bar;
}

// ---------- Result page ----------

function renderResult(data, scannedText) {
  resultBox.className = "wrap result " + (LEVEL_CLASS[data.risk_level] || "caution");
  resultBox.replaceChildren();

  const left = el("div", "col");
  left.append(buildVerdict(data), buildScale(data.risk_score));

  const middle = el("div", "col");
  middle.append(buildClues(data.findings), buildTech(data));

  const right = el("div", "col");
  right.append(
    mode === "link" ? buildLinkPanel(scannedText) : buildAnnotatedPanel(scannedText, data.findings),
  );

  const grid = el("div", "result-grid");
  grid.append(left, middle, right);

  resultBox.append(buildResultBar(data), grid);
  resultBox.hidden = false;
  resultBox.scrollIntoView({ behavior: "smooth", block: "start" });
}

// ---------- Scanning ----------

async function check() {
  const text = input.value.trim();
  errorBox.hidden = true;
  statusBox.hidden = true;
  if (!text) {
    showError(mode === "link" ? "Please paste a link to check." : "Please paste a message to check.");
    return;
  }

  // A "link" with spaces in it is really a message: switch tabs for the user.
  if (mode === "link" && !looksLikeLink(text)) setMode("message");

  const isLink = mode === "link";
  const endpoint = isLink ? "/analyze" : "/analyze-message";
  const body = isLink ? { url: text } : { text: text };

  checkBtn.disabled = true;
  checkBtn.textContent = "Analyzing...";

  const wakeTimer = setTimeout(() => {
    statusBox.textContent =
      "Waking up the server. The first scan can take up to a minute. Please wait...";
    statusBox.hidden = false;
  }, WAKE_MESSAGE_DELAY_MS);

  try {
    const response = await fetch(API + endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (response.status === 429) {
      throw new Error("You're scanning too fast. Please wait a minute and try again.");
    }
    if (!response.ok) {
      const err = await response.json().catch(() => ({}));
      throw new Error(
        typeof err.detail === "string" ? err.detail : "Something went wrong. Please try again.",
      );
    }
    setApiStatus("online", "Engine online");
    renderResult(await response.json(), text);
  } catch (e) {
    showError(
      e instanceof TypeError
        ? "Can't reach Decepta. Check your connection and try again."
        : e.message,
    );
  } finally {
    clearTimeout(wakeTimer);
    statusBox.hidden = true;
    checkBtn.disabled = false;
    checkBtn.textContent = "Analyze →";
  }
}

checkBtn.addEventListener("click", check);

// Ctrl+Enter (or Cmd+Enter on Mac) scans from the keyboard.
input.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) check();
});

// ---------- Start ----------
setMode("message");
pingServer();
