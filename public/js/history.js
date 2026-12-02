document.addEventListener("DOMContentLoaded", () => {
  if (!getToken()) {
    window.location.href = "login.html";
    return;
  }

  const logoutBtn = document.getElementById("logoutBtn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", logout);
  }

  loadHistory();
});

function formatDate(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "Unknown date" : date.toLocaleString();
}

function renderScan(scan) {
  return `
    <li>
      <details class="scan-item">
        <summary>
          <span class="scan-url">${escapeHtml(scan.url ?? "Unknown URL")}</span>
          <span class="scan-date">${escapeHtml(formatDate(scan.scanned_at))}</span>
          <span class="badge ${riskClass(scan.risk_level)}">
            ${escapeHtml(scan.score ?? "N/A")} · ${escapeHtml(scan.risk_level ?? "Unknown")}
          </span>
        </summary>

        <div class="scan-body">
          ${renderDetails(scan, true)}
        </div>
      </details>
    </li>
  `;
}

async function loadHistory() {
  const box = document.getElementById("history");
  if (!box) return;

  box.innerHTML = "<p class='empty'>Loading your scans...</p>";

  try {
    const response = await fetch(`${API}/history`, {
      headers: authHeaders()
    });

    const data = await readJSON(response);

    if (response.status === 401) {
      logout();
      return;
    }

    if (!response.ok) {
      box.innerHTML = `
        <p class="msg error">
          ${escapeHtml(parseError(data, `Could not load scans (${response.status})`))}
        </p>
      `;
      return;
    }

    const scans = Array.isArray(data) ? data : [];

    if (scans.length === 0) {
      box.innerHTML = `
        <p class="empty">
          No scans yet. <a href="dashboard.html" class="link">Scan a website</a> and it will show up here.
        </p>
      `;
      return;
    }

    box.innerHTML = `
      <p class="tip">
        ${scans.length} scan${scans.length === 1 ? "" : "s"}, newest first.
      </p>

      <ul class="scan-list">
        ${scans.map(renderScan).join("")}
      </ul>
    `;
  } catch {
    box.innerHTML = `
      <p class="msg error">
        Could not load scans. Check the backend connection.
      </p>
    `;
  }
}