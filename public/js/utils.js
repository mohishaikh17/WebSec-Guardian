function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function parseError(data, fallback) {
  if (!data) return fallback;

  if (Array.isArray(data.detail)) {
    return data.detail
      .map((error) => {
        const message = String(error.msg || "Error").replace(/^Value error,\s*/i, "");
        const location = Array.isArray(error.loc)
          ? error.loc[error.loc.length - 1]
          : "";

        return typeof location === "string" && location !== "body"
          ? `${location}: ${message}`
          : message;
      })
      .join(", ");
  }

  if (typeof data.detail === "string") {
    return data.detail;
  }

  return fallback;
}

async function readJSON(response) {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function getToken() {
  try {
    return localStorage.getItem("access_token");
  } catch {
    return null;
  }
}

function saveToken(token) {
  try {
    localStorage.setItem("access_token", token);
    return true;
  } catch {
    return false;
  }
}

function authHeaders() {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function logout() {
  try {
    localStorage.removeItem("access_token");
  } catch {
    // ignore
  }

  window.location.href = "login.html";
}

function riskClass(level) {
  const known = {
    low: "low",
    moderate: "moderate",
    high: "high"
  };

  const normalized = String(level ?? "").toLowerCase();
  return `badge-${known[normalized] || "unknown"}`;
}

function renderFinding(finding) {
  const issue = escapeHtml(finding?.issue ?? "");
  const advice = finding?.advice
    ? `<p class="advice">💡 ${escapeHtml(finding.advice)}</p>`
    : "";

  const example = finding?.example
    ? `<code class="example">${escapeHtml(finding.example)}</code>`
    : "";

  return `
    <li class="finding">
      <strong>${issue}</strong>
      ${advice}
      ${example}
    </li>
  `;
}

function renderDetails(scan, showTip = true) {
  const findings = Array.isArray(scan?.findings) ? scan.findings : [];
  const issues = Array.isArray(scan?.issues) ? scan.issues : [];
  const items = findings.length ? findings : issues.map((issue) => ({ issue }));
  const checks = Array.isArray(scan?.checks) ? scan.checks : [];

  const warning = scan?.warning
    ? `<p class="warn">⚠️ ${escapeHtml(scan.warning)}</p>`
    : "";

  const finalUrl = scan?.final_url
    ? `<p><b>Final URL:</b> ${escapeHtml(scan.final_url)}</p>`
    : "";

  const statusCode = scan?.status_code
    ? `<p><b>HTTP Status:</b> ${escapeHtml(scan.status_code)}</p>`
    : "";

  const tip = showTip && items.length
    ? `<p class="tip">Fix the findings below. Each completely fixed security area adds roughly 20 points.</p>`
    : "";

  const problems = items.length
    ? `
      ${tip}
      <h3>Detailed Findings</h3>
      <ul class="findings">
        ${items.map(renderFinding).join("")}
      </ul>
    `
    : `<p class="passed">✅ No issues found by these checks.</p>`;

  const passed = checks.length
    ? `
      <h3>Passed Checks</h3>
      <ul class="passed-list">
        ${checks.map((check) => `<li>✅ ${escapeHtml(check)}</li>`).join("")}
      </ul>
    `
    : "";

  return `
    ${finalUrl}
    ${statusCode}
    ${warning}
    ${problems}
    ${passed}
  `;
}