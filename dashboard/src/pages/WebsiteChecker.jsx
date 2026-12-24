// dashboard/src/pages/WebsiteChecker.jsx
import { useState } from "react";
import { checkWebsite } from "../api";

// verdict colors
const COLORS = {
    safe: "border-green-900 bg-green-950 text-green-200",
    suspicious: "border-amber-900 bg-amber-950 text-amber-200",
    dangerous: "border-red-900 bg-red-950 text-red-200",
};

// verdict words
const WORDS = {
    safe: "Looks safe",
    suspicious: "Be careful",
    dangerous: "Dangerous, do not use it",
};

// website checker page
export default function WebsiteChecker() {
    const [url, setUrl] = useState("");
    const [result, setResult] = useState(null);
    const [message, setMessage] = useState("");
    const [busy, setBusy] = useState(false);

    // run check
    async function run() {
        setBusy(true);
        setMessage("");
        setResult(null);
        try {
            setResult(await checkWebsite(url));
        } catch (error) {
            setMessage(error.message);
        }
        setBusy(false);
    }

    return (
        <div className="mx-auto max-w-3xl">
            <h1 className="mb-2 text-2xl font-bold">Website checker</h1>
            <p className="mb-4 text-slate-400">
                Paste a website or a link from an email or text.
                WatchTower tells you if it looks safe.
            </p>

            <div className="mb-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
                <input
                    value={url}
                    onChange={(event) => setUrl(event.target.value)}
                    placeholder="example.com or paste the full link"
                    className="mb-3 w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-slate-100"
                />
                <button
                    onClick={run}
                    disabled={busy || !url.trim()}
                    className="rounded-lg bg-blue-600 px-4 py-2 font-semibold hover:bg-blue-500 disabled:opacity-50"
                >
                    {busy ? "Checking..." : "Check this website"}
                </button>
                {message && <p className="mt-3 text-red-300">{message}</p>}
            </div>

            {result && (
                <div className={"rounded-xl border p-5 " + COLORS[result.verdict]}>
                    <h2 className="mb-1 text-xl font-bold">
                        {WORDS[result.verdict]}
                    </h2>
                    <p className="mb-3 break-all text-sm opacity-80">
                        {result.url}
                    </p>
                    {result.findings.length === 0 && (
                        <p>No warning signs found.</p>
                    )}
                    {result.findings.map((finding) => (
                        <div
                            key={finding.check}
                            className="border-t border-white/10 py-2"
                        >
                            <strong>{finding.check}</strong>
                            <p className="text-sm opacity-90">{finding.detail}</p>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
}