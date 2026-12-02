function showMessage(text, isError = false) {
  const msg = document.getElementById("msg");
  if (!msg) return;
  msg.textContent = text;
  msg.className = isError ? "msg error" : "msg success";
}

// POST JSON and never throw on non-JSON responses
async function postJSON(path, payload) {
  const res = await fetch(`${API}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
  return { res, data: await readJSON(res) };
}

// REGISTER
async function register() {
  const username = document.getElementById("reg-username").value.trim();
  const password = document.getElementById("reg-password").value;
  const btn = document.getElementById("registerBtn");

  if (!username || !password) {
    showMessage("Fill all fields", true);
    return;
  }

  btn.disabled = true;
  btn.textContent = "Registering...";

  try {
    const { res, data } = await postJSON("/register", { username, password });

    if (res.ok) {
      showMessage("Registered! Redirecting...");
      setTimeout(() => (location.href = "login.html"), 1000);
    } else {
      showMessage(parseError(data, `Registration failed (${res.status})`), true);
    }
  } catch {
    showMessage("Server not running (or CORS blocked)", true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Register";
  }
}

// LOGIN
async function login() {
  const username = document.getElementById("login-username").value.trim();
  const password = document.getElementById("login-password").value;
  const btn = document.getElementById("loginBtn");

  if (!username || !password) {
    showMessage("Fill all fields", true);
    return;
  }

  btn.disabled = true;
  btn.textContent = "Logging in...";

  try {
    const { res, data } = await postJSON("/login", { username, password });

    if (res.ok && data && data.access_token) {
      if (!saveToken(data.access_token)) {
        showMessage("Your browser blocked local storage, so you can't stay logged in.", true);
        return;
      }
      location.href = "dashboard.html";
      return;
    }

    showMessage(parseError(data, "Invalid credentials"), true);
  } catch {
    showMessage("Server not running (or CORS blocked)", true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Login";
  }
}
