// dashboard/src/api.js
const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8001";
const AUTH = import.meta.env.VITE_AUTH_URL || "http://127.0.0.1:8002";
const DEVICES = import.meta.env.VITE_DEVICES_URL || "http://127.0.0.1:8003";
const PHISHING = import.meta.env.VITE_PHISHING_URL || "http://127.0.0.1:8004";
const CHECKER = import.meta.env.VITE_CHECKER_URL || "http://127.0.0.1:8005";

// token
export function getToken() {
    return localStorage.getItem("wt_token");
}

// headers
export function authHeaders() {
    const headers = { "Content-Type": "application/json" };
    const token = getToken();
    if (token) {
        headers["Authorization"] = "Bearer " + token;
    }
    return headers;
}

// get json
async function getJson(url) {
    const response = await fetch(url, { headers: authHeaders() });
    if (!response.ok) {
        throw new Error("request failed: " + response.status);
    }
    return response.json();
}

// send json
async function sendJson(url, method, body) {
    const response = await fetch(url, {
        method: method,
        headers: authHeaders(),
        body: JSON.stringify(body),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "request failed: " + response.status);
    }
    return data;
}

// overview
export function getOverview() {
    return getJson(API + "/overview");
}

// alerts
export function getAlerts() {
    return getJson(API + "/alerts");
}

// alert detail
export function getAlert(id) {
    return getJson(API + "/alerts/" + id);
}
export const getAlertDetail = getAlert;

// review verdict
export function reviewVerdict(verdictId, decision, correction) {
    return sendJson(API + "/verdicts/" + verdictId + "/review", "POST", {
        decision: decision,
        status: decision,
        correction: correction || null,
        corrected_verdict: correction || null,
    });
}

// incidents
export function getIncidents() {
    return getJson(API + "/incidents");
}

// one incident
export function getIncident(id) {
    return getJson(API + "/incidents/" + id);
}

// create incident
export function createIncident(alertId) {
    return sendJson(API + "/incidents", "POST", { alert_id: alertId });
}

// update incident
export function updateIncident(id, status, notes) {
    return sendJson(API + "/incidents/" + id, "PATCH", {
        status: status,
        notes: notes,
    });
}

// shift log
export function getShiftLog(hours) {
    return getJson(API + "/shift-log?hours=" + (hours || 24));
}

// hosts and users
export function getHosts() {
    return getJson(API + "/hosts");
}

// scans
export function getScans() {
    return getJson(API + "/scans");
}
export const getScanner = getScans;

// phishing list
export function getPhishing() {
    return getJson(API + "/phishing");
}

// intel
export function getIntel() {
    return getJson(API + "/intel");
}

// updates
export function getUpdates() {
    return getJson(API + "/updates");
}

// devices
export function getDevices() {
    return getJson(DEVICES + "/devices");
}

// current account
export function getMe() {
    return getJson(AUTH + "/me");
}

// login
export async function login(email, password) {
    const response = await fetch(AUTH + "/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email, password: password }),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "sign in failed");
    }
    localStorage.setItem("wt_token", data.token);
    return data;
}

// signup
export async function signup(email, password) {
    const response = await fetch(AUTH + "/signup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: email, password: password }),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "sign up failed");
    }
    localStorage.setItem("wt_token", data.token);
    return data;
}

// logout
export function logout() {
    localStorage.removeItem("wt_token");
}

// check phishing now
export async function checkPhishing() {
    const response = await fetch(PHISHING + "/check", {
        method: "POST",
        headers: authHeaders(),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "check failed");
    }
    return data;
}

// create device key
export async function createDeviceKey() {
    const response = await fetch(AUTH + "/device-keys", {
        method: "POST",
        headers: authHeaders(),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "could not create key");
    }
    return data.device_key;
}

// check one website
export async function checkWebsite(url) {
    const response = await fetch(CHECKER + "/check", {
        method: "POST",
        headers: authHeaders(),
        body: JSON.stringify({ url: url }),
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "check failed");
    }
    return data;
}


// connected email status
export function getEmailConnection() {
    return getJson(`${PHISHING}/connection`);
}

// google sign in address
export function getConnectUrl() {
    return getJson(`${PHISHING}/connect-url`);
}