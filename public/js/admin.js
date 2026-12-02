let cachedUsers = [];
let cachedScans = [];

document.addEventListener("DOMContentLoaded", async () => {
  if (!getToken()) {
    window.location.href = "login.html";
    return;
  }

  document
    .getElementById("logoutBtn")
    ?.addEventListener("click", logout);

  document
    .getElementById("refreshAllBtn")
    ?.addEventListener("click", refreshAll);

  document
    .getElementById("refreshUsersBtn")
    ?.addEventListener("click", loadUsers);

  document
    .getElementById("refreshScansBtn")
    ?.addEventListener("click", loadScans);

  document
    .getElementById("userSearch")
    ?.addEventListener("input", renderUsers);

  document
    .getElementById("scanSearch")
    ?.addEventListener("input", renderScans);

  document
    .getElementById("riskFilter")
    ?.addEventListener("change", renderScans);

  await verifyAdmin();
});

async function verifyAdmin() {
  const message = document.getElementById("adminMessage");

  try {
    const response = await fetch(`${API}/me`, {
      headers: authHeaders()
    });

    const data = await readJSON(response);

    if (response.status === 401) {
      logout();
      return;
    }

    if (!response.ok || data?.role !== "admin") {
      message.innerHTML = `
        <div class="admin-alert admin-alert-error">
          <strong>Access denied</strong>
          <span>This page is restricted to administrators.</span>
        </div>
      `;

      return;
    }

    const identity = document.getElementById("adminIdentity");

    if (identity) {
      identity.textContent = data.email || data.username || "Administrator";
    }

    message.innerHTML = `
      <div class="admin-alert admin-alert-success">
        <strong>Administrator access verified</strong>
        <span>System monitoring is active.</span>
      </div>
    `;

    await refreshAll();
  } catch (error) {
    console.error("Admin verification failed:", error);

    message.innerHTML = `
      <div class="admin-alert admin-alert-error">
        <strong>Connection error</strong>
        <span>Could not connect to the FastAPI server.</span>
      </div>
    `;
  }
}

async function refreshAll() {
  const refreshButton = document.getElementById("refreshAllBtn");

  if (refreshButton) {
    refreshButton.disabled = true;
    refreshButton.textContent = "Refreshing...";
  }

  await Promise.all([
    loadUsers(),
    loadScans()
  ]);

  updateStatistics();

  if (refreshButton) {
    refreshButton.disabled = false;
    refreshButton.textContent = "Refresh Data";
  }
}

async function loadUsers() {
  const container = document.getElementById("users");

  if (!container) return;

  container.innerHTML = `
    <p class="admin-loading">Loading users...</p>
  `;

  try {
    const response = await fetch(`${API}/admin/users`, {
      headers: authHeaders()
    });

    const data = await readJSON(response);

    if (response.status === 401) {
      logout();
      return;
    }

    if (response.status === 403) {
      showAdminError(container, "Administrator access required.");
      return;
    }

    if (!response.ok) {
      showAdminError(
        container,
        parseError(data, "Could not load users.")
      );
      return;
    }

    cachedUsers = Array.isArray(data) ? data : [];
    renderUsers();
  } catch (error) {
    console.error("Loading users failed:", error);
    showAdminError(container, "Could not load users.");
  }
}

function renderUsers() {
  const container = document.getElementById("users");
  const searchInput = document.getElementById("userSearch");

  if (!container) return;

  const searchTerm = String(searchInput?.value || "")
    .trim()
    .toLowerCase();

  const users = cachedUsers.filter(user => {
    const email = String(user.email || "").toLowerCase();
    const username = String(user.username || "").toLowerCase();

    return (
      !searchTerm ||
      email.includes(searchTerm) ||
      username.includes(searchTerm)
    );
  });

  if (!cachedUsers.length) {
    container.innerHTML = `
      <p class="admin-empty">No registered users found.</p>
    `;
    return;
  }

  if (!users.length) {
    container.innerHTML = `
      <p class="admin-empty">No users match your search.</p>
    `;
    return;
  }

  container.innerHTML = `
    <div class="admin-table-wrapper">
      <table class="admin-table">
        <thead>
          <tr>
            <th>Email</th>
            <th>Username</th>
            <th>Role</th>
            <th>Registered</th>
          </tr>
        </thead>

        <tbody>
          ${users.map(user => `
            <tr>
              <td>${escapeHtml(user.email || "Unknown")}</td>
              <td>${escapeHtml(user.username || "Unknown")}</td>
              <td>
                <span class="role-badge ${getRoleClass(user.role)}">
                  ${escapeHtml(user.role || "user")}
                </span>
              </td>
              <td>${escapeHtml(formatAdminDate(user.created_at))}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>

    <p class="admin-table-footer">
      Showing ${users.length} of ${cachedUsers.length} users
    </p>
  `;
}

async function loadScans() {
  const container = document.getElementById("scans");

  if (!container) return;

  container.innerHTML = `
    <p class="admin-loading">Loading scan activity...</p>
  `;

  try {
    const response = await fetch(`${API}/admin/scans`, {
      headers: authHeaders()
    });

    const data = await readJSON(response);

    if (response.status === 401) {
      logout();
      return;
    }

    if (response.status === 403) {
      showAdminError(container, "Administrator access required.");
      return;
    }

    if (!response.ok) {
      showAdminError(
        container,
        parseError(data, "Could not load scan activity.")
      );
      return;
    }

    cachedScans = Array.isArray(data) ? data : [];
    renderScans();
  } catch (error) {
    console.error("Loading scans failed:", error);
    showAdminError(container, "Could not load scan activity.");
  }
}

function renderScans() {
  const container = document.getElementById("scans");
  const searchInput = document.getElementById("scanSearch");
  const riskFilter = document.getElementById("riskFilter");

  if (!container) return;

  const searchTerm = String(searchInput?.value || "")
    .trim()
    .toLowerCase();

  const selectedRisk = String(riskFilter?.value || "all")
    .toLowerCase();

  const scans = cachedScans.filter(scan => {
    const username = String(scan.username || "").toLowerCase();
    const email = String(scan.email || "").toLowerCase();
    const url = String(scan.url || "").toLowerCase();
    const risk = String(scan.risk_level || "").toLowerCase();

    const matchesSearch =
      !searchTerm ||
      username.includes(searchTerm) ||
      email.includes(searchTerm) ||
      url.includes(searchTerm);

    const matchesRisk =
      selectedRisk === "all" ||
      risk === selectedRisk;

    return matchesSearch && matchesRisk;
  });

  if (!cachedScans.length) {
    container.innerHTML = `
      <p class="admin-empty">No scan activity found.</p>
    `;
    return;
  }

  if (!scans.length) {
    container.innerHTML = `
      <p class="admin-empty">No scans match the selected filters.</p>
    `;
    return;
  }

  container.innerHTML = `
    <div class="admin-table-wrapper">
      <table class="admin-table">
        <thead>
          <tr>
            <th>User</th>
            <th>Scanned URL</th>
            <th>Score</th>
            <th>Risk Level</th>
            <th>Scanned At</th>
          </tr>
        </thead>

        <tbody>
          ${scans.map(scan => `
            <tr>
              <td>
                <strong>
                  ${escapeHtml(scan.username || "Unknown user")}
                </strong>
                <br>
                <span class="small-text">
                  ${escapeHtml(scan.email || "Unknown email")}
                </span>
              </td>

              <td class="url-cell">
                ${escapeHtml(scan.url || "Unknown URL")}
              </td>

              <td>
                <strong>${escapeHtml(scan.score ?? "N/A")}</strong>
                <span class="small-text">/ 100</span>
              </td>

              <td>
                <span class="badge ${riskClass(scan.risk_level)}">
                  ${escapeHtml(scan.risk_level || "Unknown")}
                </span>
              </td>

              <td>
                ${escapeHtml(formatAdminDate(scan.scanned_at))}
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>

    <p class="admin-table-footer">
      Showing ${scans.length} of ${cachedScans.length} scans
    </p>
  `;
}

function updateStatistics() {
  const totalUsers = document.getElementById("totalUsers");
  const totalScans = document.getElementById("totalScans");
  const highRiskScans = document.getElementById("highRiskScans");
  const averageScore = document.getElementById("averageScore");

  const highRisk = cachedScans.filter(scan =>
    String(scan.risk_level || "").toLowerCase() === "high"
  );

  const numericScores = cachedScans
    .map(scan => Number(scan.score))
    .filter(score => Number.isFinite(score));

  const average = numericScores.length
    ? Math.round(
        numericScores.reduce((sum, score) => sum + score, 0)
        / numericScores.length
      )
    : null;

  if (totalUsers) {
    totalUsers.textContent = cachedUsers.length;
  }

  if (totalScans) {
    totalScans.textContent = cachedScans.length;
  }

  if (highRiskScans) {
    highRiskScans.textContent = highRisk.length;
  }

  if (averageScore) {
    averageScore.textContent = average === null
      ? "—"
      : `${average}/100`;
  }
}

function showAdminError(container, message) {
  container.innerHTML = `
    <p class="admin-error-text">
      ${escapeHtml(message)}
    </p>
  `;
}

function getRoleClass(role) {
  return String(role || "").toLowerCase() === "admin"
    ? "role-admin"
    : "role-user";
}

function formatAdminDate(value) {
  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "Unknown date"
    : date.toLocaleString();
}