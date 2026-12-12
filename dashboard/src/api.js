// src/api.js
// Dashboard API client (port 8001).

// Dev api
//const API = "http://127.0.0.1:8001";

// hosted api url from the build environment wins, local address otherwise
const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8001";

// auth service and devices service addresses
const AUTH = import.meta.env.VITE_AUTH_URL || "http://127.0.0.1:8002";
const DEVICES = import.meta.env.VITE_DEVICES_URL || "http://127.0.0.1:8003";
const PHISHING = import.meta.env.VITE_PHISHING_URL || "http://127.0.0.1:8004";

// the saved login token, or null
export function getToken() {
    return localStorage.getItem("wt_token");
}

// headers for one call, with the login token when there is one
function authHeaders() {
    const headers = { "Content-Type": "application/json" };
    const token = getToken();
    if (token) {
        headers["Authorization"] = "Bearer " + token;
    }
    return headers;
}

async function getJson(path) {
    const res = await fetch(API + path, { headers: authHeaders() });
    if (!res.ok) {
        throw new Error(`API ${res.status} on ${path}`);
    }
    return res.json();
}

export function getOverview() {
    return getJson("/overview");
}

export function getAlerts() {
    return getJson("/alerts");
}

export function getAlert(id) {
    return getJson(`/alerts/${id}`);
}

export async function reviewVerdict(verdictId, decision, humanVerdict) {
    const res = await fetch(`${API}/verdicts/${verdictId}/review`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            decision: decision,
            human_verdict: humanVerdict ?? null,
        }),
    });
    if (!res.ok) {
        throw new Error(`review failed: API ${res.status}`);
    }
    return res.json();
}
export function getIncidents() {
    return getJson("/incidents");
}

export function getIncident(id) {
    return getJson(`/incidents/${id}`);
}

export async function createIncident(alertId) {
    const res = await fetch(`${API}/incidents`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alert_id: alertId }),
    });
    if (!res.ok) {
        throw new Error(`create incident failed: API ${res.status}`);
    }
    return res.json();
}

export async function updateIncident(id, status, notes) {
    const res = await fetch(`${API}/incidents/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: status, notes: notes ?? null }),
    });
    if (!res.ok) {
        throw new Error(`update incident failed: API ${res.status}`);
    }
    return res.json();
}

// shift summary for a window in hours
export function getShiftLog(hours) {
    return getJson(`/shift-log?hours=${hours}`);
}

// hosts and users summary
export function getHosts() {
    return getJson("/hosts");
}

// Scan
export function getScans() {
    return getJson("/scans");
}

// Phishing
export function getPhishing() {
    return getJson("/phishing");
}

// check the connected mailbox now, at the phishing service
export async function checkPhishing() {
    const res = await fetch(`${PHISHING}/check`, {
        method: "POST",
        headers: authHeaders(),
    });
    const data = await res.json();
    if (!res.ok) {
        throw new Error(data.detail || `check failed: API ${res.status}`);
    }
    return data;
}

//Intel
export function getIntel() {
    return getJson("/intel");
}

//
export function getUpdates() {
    return getJson("/updates");
}

// log in at the auth service, save the token, return the account
export async function login(email, password) {
    const res = await fetch(`${AUTH}/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email, password: password }),
    });
    if (!res.ok) {
        throw new Error(`login failed: API ${res.status}`);
    }
    const data = await res.json();
    localStorage.setItem("wt_token", data.token);
    return data;
}

// log out, drop the saved token
export function logout() {
    localStorage.removeItem("wt_token");
}

// this account's devices, from the devices service
export async function getDevices() {
    const res = await fetch(`${DEVICES}/devices`, { headers: authHeaders() });
    if (!res.ok) {
        throw new Error(`API ${res.status} on /devices`);
    }
    return res.json();
}

// sign up at the auth service, save the token, return the account
export async function signup(email, password) {
    const res = await fetch(`${AUTH}/signup`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email, password: password }),
    });
    if (!res.ok) {
        throw new Error(`signup failed: API ${res.status}`);
    }
    const data = await res.json();
    localStorage.setItem("wt_token", data.token);
    return data;
}