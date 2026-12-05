// src/pages/Login.jsx
// front door page, sign up and sign in, through api.js

import { useState } from "react";
import { login, signup } from "../api";

const inputStyle = {
    width: "100%",
    padding: "10px",
    marginTop: "4px",
    background: "#0f172a",
    color: "#f1f5f9",
    border: "1px solid #475569",
    borderRadius: "6px",
    boxSizing: "border-box",
};

const mainButtonStyle = {
    width: "100%",
    padding: "12px",
    background: "#2563eb",
    color: "#ffffff",
    border: "1px solid #2563eb",
    borderRadius: "6px",
    fontWeight: "bold",
    cursor: "pointer",
};

const switchButtonStyle = {
    padding: "8px 12px",
    background: "transparent",
    color: "#f1f5f9",
    border: "1px solid #475569",
    borderRadius: "6px",
    cursor: "pointer",
};

export default function Login({ onLogin }) {
    const [mode, setMode] = useState("signup");
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);

    async function handleSubmit(event) {
        event.preventDefault();
        setError("");
        setBusy(true);
        try {
            const data = mode === "signup"
                ? await signup(email, password)
                : await login(email, password);
            onLogin(data);
        } catch (err) {
            setError(mode === "signup"
                ? "Could not create the account. If it already exists, sign in instead."
                : "Bad email or password.");
            setBusy(false);
        }
    }

    function switchMode(next) {
        setMode(next);
        setError("");
    }

    return (
        <div style={{ maxWidth: "360px", margin: "60px auto", padding: "24px", border: "1px solid #334155", borderRadius: "10px" }}>
            <h1>WatchTower</h1>
            {mode === "signup" ? (
                <p>Create your account to start monitoring your devices.</p>
            ) : (
                <p>Sign in to your account.</p>
            )}
            <form onSubmit={handleSubmit}>
                <div style={{ marginBottom: "12px" }}>
                    <label>Email</label>
                    <input
                        type="email"
                        value={email}
                        onChange={(event) => setEmail(event.target.value)}
                        style={inputStyle}
                        required
                    />
                </div>
                <div style={{ marginBottom: "12px" }}>
                    <label>Password</label>
                    <input
                        type="password"
                        value={password}
                        onChange={(event) => setPassword(event.target.value)}
                        style={inputStyle}
                        required
                    />
                </div>
                {error && <p style={{ color: "#f87171" }}>{error}</p>}
                <button type="submit" disabled={busy} style={mainButtonStyle}>
                    {busy ? "Please wait..." : mode === "signup" ? "Create account" : "Sign in"}
                </button>
            </form>
            {mode === "signup" ? (
                <p style={{ marginTop: "16px" }}>
                    Already have an account?{" "}
                    <button type="button" style={switchButtonStyle} onClick={() => switchMode("signin")}>
                        Sign in
                    </button>
                </p>
            ) : (
                <p style={{ marginTop: "16px" }}>
                    New here?{" "}
                    <button type="button" style={switchButtonStyle} onClick={() => switchMode("signup")}>
                        Create an account
                    </button>
                </p>
            )}
        </div>
    );
}