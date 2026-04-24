import { redirectIfLoggedIn, showToast } from "./common.js";
import { setSession } from "./api.js";

redirectIfLoggedIn();

const form = document.getElementById("loginForm");
const statusElement = document.getElementById("loginStatus");
const loginBtn = document.getElementById("loginBtn");

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const formData = new FormData(form);
  const payload = Object.fromEntries(formData.entries());

  statusElement.className = "ld-status hidden";
  statusElement.textContent = "";
  loginBtn.classList.add("loading");

  try {
    const response = await fetch("/login", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload)
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.message || "Login failed.");
    }

    setSession(data);
    showToast("Access granted", "Security workspace unlocked.");
    
    // Smooth transition
    setTimeout(() => {
      window.location.href = "/dashboard.html";
    }, 800);
  } catch (error) {
    loginBtn.classList.remove("loading");
    statusElement.className = "ld-status error";
    statusElement.textContent = error.message;
  }
});

