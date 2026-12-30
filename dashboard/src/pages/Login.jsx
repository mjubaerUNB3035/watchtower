// dashboard/src/pages/Login.jsx
import { useState } from "react";
import { login, signup } from "../api";

// login page
export default function Login({ onDone }) {
    const [mode, setMode] = useState("signup");
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [message, setMessage] = useState("");
    const [busy, setBusy] = useState(false);

    // submit form
    async function handleSubmit(event) {
        event.preventDefault();
        setBusy(true);
        setMessage("");
        try {
            if (mode === "signup") {
                await signup(email, password);
            } else {
                await login(email, password);
            }
            onDone();
        } catch (error) {
            if (mode === "signup") {
                setMessage(
                    "Could not create account. If it already exists, sign in instead."
                );
            } else {
                setMessage("Could not sign in. Check email and password.");
            }
        }
        setBusy(false);
    }

    return (
        <div
            style={{ background: "#f8fafc", color: "#0f172a" }}
            className="flex min-h-screen items-center justify-center px-4"
        >
            <form
                onSubmit={handleSubmit}
                style={{ background: "#ffffff", color: "#0f172a" }}
                className="w-full max-w-md rounded-2xl border border-slate-300 p-8 shadow-xl"
            >
                <h1 className="mb-1 text-3xl font-bold">WatchTower</h1>
                <p className="mb-6 text-slate-600">
                    {mode === "signup"
                        ? "Create your account to start monitoring your devices."
                        : "Sign in to your account."}
                </p>

                <label className="mb-1 block font-semibold">Email</label>
                <input
                    type="email"
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    required
                    style={{ background: "#ffffff", color: "#0f172a" }}
                    className="mb-4 w-full rounded-lg border border-slate-400 px-3 py-2 outline-none focus:border-blue-600"
                />

                <label className="mb-1 block font-semibold">Password</label>
                <input
                    type="password"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    required
                    style={{ background: "#ffffff", color: "#0f172a" }}
                    className="mb-4 w-full rounded-lg border border-slate-400 px-3 py-2 outline-none focus:border-blue-600"
                />

                {message && <p className="mb-4 text-red-600">{message}</p>}

                <button
                    type="submit"
                    disabled={busy}
                    className="w-full rounded-lg bg-blue-600 px-4 py-3 font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
                >
                    {busy
                        ? "Please wait..."
                        : mode === "signup"
                            ? "Create account"
                            : "Sign in"}
                </button>

                <div className="mt-5 flex items-center justify-between gap-3">
                    <span className="text-slate-600">
                        {mode === "signup"
                            ? "Already have an account?"
                            : "New to WatchTower?"}
                    </span>
                    <button
                        type="button"
                        onClick={() => {
                            setMode(mode === "signup" ? "login" : "signup");
                            setMessage("");
                        }}
                        style={{ background: "#ffffff", color: "#0f172a" }}
                        className="rounded-lg border border-slate-400 px-4 py-2 font-semibold hover:bg-slate-100"
                    >
                        {mode === "signup" ? "Sign in" : "Create account"}
                    </button>
                </div>
            </form>
        </div>
    );
}