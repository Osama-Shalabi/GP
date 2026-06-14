const API_BASE = "http://127.0.0.1:8000/api";

const loginForm = document.getElementById("loginForm");
const messageBox = document.getElementById("message");
const submitBtn = document.getElementById("submitBtn");

function setMessage(text, type = "") {
  messageBox.textContent = text;
  messageBox.className = "message";
  if (type) {
    messageBox.classList.add(`is-${type}`);
  }
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value;

  if (!username || !password) {
    setMessage("Enter your username and password.", "error");
    return;
  }

  submitBtn.disabled = true;
  submitBtn.textContent = "Signing in...";
  setMessage("");

  try {
    const response = await fetch(`${API_BASE}/auth/login/`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        username,
        password,
      }),
    });

    const data = await response.json();

    if (!response.ok) {
      const detail =
        data.detail ||
        data.non_field_errors?.[0] ||
        data.username?.[0] ||
        data.password?.[0] ||
        data[0] ||
        "Login failed.";
      setMessage(detail, "error");
      return;
    }

    localStorage.setItem("token", data.token);
    localStorage.setItem("uebaUser", JSON.stringify(data.user));
    setMessage(`Signed in as ${data.user.username}.`, "success");
    window.setTimeout(() => {
      window.location.href = "./overview.html";
    }, 500);
  } catch (error) {
    setMessage(`Error connecting to API: ${error.message}`, "error");
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Sign in";
  }
});
