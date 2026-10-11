// Use the local backend when the page is opened from this computer,
// and the live Render backend everywhere else (Firebase, your phone, etc.).
const IS_LOCAL =
  location.hostname === "127.0.0.1" || location.hostname === "localhost";
const API = IS_LOCAL
  ? "http://127.0.0.1:8000"
  : "https://decepta-api.onrender.com";

// If the server hasn't answered after this many milliseconds, tell the
// user it is probably waking up (Render's free tier sleeps when idle).
const WAKE_MESSAGE_DELAY_MS = 4000;

const input = document.getElementById("input");
const button = document.getElementById("check-btn");
const errorBox = document.getElementById("error");
const resultBox = document.getElementById("result");

// A "link" is one piece of text with no spaces. Anything else is a message.
function looksLikeLink(text) {
  return (
    !/\s/.test(text) &&
    (/^https?:\/\//i.test(text) || /^[\w-]+(\.[\w-]+)+/.test(text))
  );
}

const LEVEL_CLASS = {
  "Low risk": "low",
  Caution: "caution",
  Suspicious: "suspicious",
  "High risk": "high",
};

// Build the result with textContent (not innerHTML) so submitted text
// can never be interpreted as HTML. This prevents XSS.
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// A small status line for the "waking up" message, placed above the error box.
const statusBox = el("p", "muted");
statusBox.hidden = true;
errorBox.before(statusBox);

function renderResult(data) {
  resultBox.replaceChildren();

  const badge = el(
    "span",
    "badge " + (LEVEL_CLASS[data.risk_level] || "caution"),
    data.risk_level,
  );
  resultBox.append(badge, el("p", "result-summary", data.summary));

  if (data.findings.length > 0) {
    resultBox.append(el("h3", null, "Why we think so"));
    for (const f of data.findings) {
      const row = el("div", "finding");
      row.append(
        el("strong", null, f.title),
        el("span", "muted", f.why_it_matters),
      );
      resultBox.append(row);
    }
  }

  const action = el("div", "action");
  action.append(
    el("strong", null, "What you should do"),
    el("p", null, data.recommended_action),
  );
  resultBox.append(action);

  const details = el("details");
  details.append(el("summary", null, "Technical details"));
  details.append(el("p", null, "Risk score: " + data.risk_score + "/100"));
  for (const f of data.findings) {
    details.append(
      el("p", null, "+" + f.points + "  "),
      el("code", null, f.technical_detail),
    );
  }
  resultBox.append(details);

  resultBox.hidden = false;
}

async function check() {
  const text = input.value.trim();
  errorBox.hidden = true;
  statusBox.hidden = true;
  if (!text) {
    errorBox.textContent = "Please paste something to check.";
    errorBox.hidden = false;
    return;
  }

  const isLink = looksLikeLink(text);
  const endpoint = isLink ? "/analyze" : "/analyze-message";
  const body = isLink ? { url: text } : { text: text };

  button.disabled = true;
  button.textContent = "Checking...";

  // If the request is slow, explain why instead of leaving the user guessing.
  const wakeTimer = setTimeout(() => {
    statusBox.textContent =
      "Waking up the server. This can take up to a minute the first time. Please wait...";
    statusBox.hidden = false;
  }, WAKE_MESSAGE_DELAY_MS);

  try {
    const response = await fetch(API + endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (response.status === 429) {
      throw new Error(
        "You're checking too fast. Please wait a minute and try again.",
      );
    }
    if (!response.ok) {
      const err = await response.json().catch(() => ({}));
      throw new Error(
        typeof err.detail === "string"
          ? err.detail
          : "Something went wrong. Please try again.",
      );
    }
    renderResult(await response.json());
  } catch (e) {
    errorBox.textContent = e.message.includes("fetch")
      ? "Can't reach Decepta. Check your connection and try again."
      : e.message;
    errorBox.hidden = false;
  } finally {
    clearTimeout(wakeTimer);
    statusBox.hidden = true;
    button.disabled = false;
    button.textContent = "Check it";
  }
}

button.addEventListener("click", check);
