// src/pages/Login.jsx
// sign in page, talks to the auth service through api.js

import { useState } from "react";
import { login } from "../api";

export default function Login({ onLogin }) {
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [error, setError] = useState("");
    const [busy, setBusy] = useState(false);

    async function handleSubmit(event) {
        event.preventDefault();
        setError("");
        setBusy(true);
        try {
            const data = await login(email, password);
            onLogin(data);
        } catch (err) {
            setError("Bad email or password.");
            setBusy(false);
        }
    }

    return (
        <div style={{ maxWidth: "340px", margin: "80px auto", padding: "24px" }}>
            <h1>WatchTower</h1>
            <p>Sign in to your account.</p>
            <form onSubmit={handleSubmit}>
                <div style={{ marginBottom: "12px" }}>
                    <label>Email</label>
                    <input
                        type="email"
                        value={email}
                        onChange={(event) => setEmail(event.target.value)}
                        style={{ width: "100%", padding: "8px", marginTop: "4px" }}
                        required
                    />
                </div>
                <div style={{ marginBottom: "12px" }}>
                    <label>Password</label>
                    <input
                        type="password"
                        value={password}
                        onChange={(event) => setPassword(event.target.value)}
                        style={{ width: "100%", padding: "8px", marginTop: "4px" }}
                        required
                    />
                </div>
                {error && <p style={{ color: "red" }}>{error}</p>}
                <button type="submit" disabled={busy} style={{ width: "100%", padding: "10px" }}>
                    {busy ? "Signing in..." : "Sign in"}
                </button>
            </form>
        </div>
    );
}