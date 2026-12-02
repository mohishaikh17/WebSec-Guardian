document.addEventListener("DOMContentLoaded", async () => {
  if (!getToken()) {
    window.location.href = "login.html";
    return;
  }

  const scanForm = document.getElementById("scanForm");
  const logoutBtn = document.getElementById("logoutBtn");

  if (scanForm) {
    scanForm.addEventListener("submit", (event) => {
      event.preventDefault();
      scan();
    });
  }

  if (logoutBtn) {
    logoutBtn.addEventListener("click", logout);
  }

  await loadCurrentUser();
});

async function loadCurrentUser() {
  try {
    const response = await fetch(`${API}/me`, {
      headers: authHeaders()
    });

    if (response.status === 401) {
      logout();
      return;
    }

    const data = await readJSON(response);

    if (!response.ok) {
      return;
    }

    const whoami = document.getElementById("whoami");
    if (whoami) {
      whoami.textContent = data.username || data.email || "";
    }

    const adminLink = document.getElementById("adminLink");
    if (adminLink && data.role === "admin") {
      adminLink.style.display = "inline-block";
    }
  } catch {
    // ignore
  }
}

async function scan() {
  const urlInput = document.getElementById("url");
  const result = document.getElementById("result");
  const button = document.getElementById("scanBtn");

  let url = urlInput.value.trim();

  if (!url) {
    result.innerHTML = `
      <div class="card error-card">
        Enter a website address.
      </div>
    `;
    return;
  }

  if (!/^https?:\/\//i.test(url)) {
    url = `https://${url}`;
  }

  button.disabled = true;
  button.textContent = "Scanning...";

  result.innerHTML = `
    <div class="card">
      🔍 Scanning ${escapeHtml(url)}...
    </div>
  `;

  try {
    const response = await fetch(`${API}/scan?url=${encodeURIComponent(url)}`, {
      headers: authHeaders()
    });

    const data = await readJSON(response);

    if (response.status === 401) {
      logout();
      return;
    }

    if (!response.ok) {
      result.innerHTML = `
        <div class="card error-card">
          ${escapeHtml(
            parseError(data, `Scan failed (${response.status})`)
          )}
        </div>
      `;
      return;
    }

    result.innerHTML = `
      <div class="card result-card">
        <h2>Scan Result</h2>

        <p>
          <b>Scanned URL:</b>
          ${escapeHtml(data.url || url)}
        </p>

        <p>
          <b>Score:</b>
          ${escapeHtml(data.score ?? "N/A")} / 100
        </p>

        <p>
          <b>Risk Level:</b>
          <span class="badge ${riskClass(data.risk_level)}">
            ${escapeHtml(data.risk_level || "Unknown")}
          </span>
        </p>

        ${renderDetails(data, true)}
      </div>
    `;
  } catch (error) {
    console.error("Scan request failed:", error);
    result.innerHTML = `
      <div class="card error-card">
        <h3>Request failed</h3>
        <p>Make sure the FastAPI server is running, and that the page is opened from http://localhost:5500 or http://127.0.0.1:5500.</p>
        <p class="small-text">${escapeHtml(error?.message || "Unknown browser error")}</p>
      </div>
    `;
  } finally {
    button.disabled = false;
    button.textContent = "Scan";
  }
}