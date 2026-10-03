const API_BASE = "/api";

async function loadDashboard() {
  const users = await fetch("/api/users").then(r => r.json());
  const orders = await fetch("/api/orders").then(r => r.json());
  console.log(users, orders);
}

// Mobile-only calls (not used by the web dashboard)
function loadMobileProfile() {
  return fetch("/api/mobile/profile").then(r => r.json());
}

// Hard case: the path is built from a variable, so a plain "/api/..." search misses it
function loadMobileSettings() {
  return fetch(API_BASE + "/mobile/settings").then(r => r.json());
}

// Dead reference: the code mentions this endpoint, but the server no longer has it
function loadPromoBanner() {
  return fetch("/api/promo/banner").then(r => r.json());
}

loadDashboard();