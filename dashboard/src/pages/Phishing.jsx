// dashboard/src/pages/Phishing.jsx
import { useEffect, useState } from "react";
import {
    checkPhishing,
    getConnectUrl,
    getEmailConnection,
    getPhishing,
} from "../api";

// verdict color
function verdictColor(verdict) {
    if (verdict === "phishing") return "text-red-400";
    if (verdict === "suspicious") return "text-amber-400";
    if (verdict === "safe") return "text-green-400";
    return "text-slate-400";
}

// phishing page
export default function Phishing() {
    const [reports, setReports] = useState([]);
    const [connection, setConnection] = useState(null);
    const [message, setMessage] = useState("");
    const [checking, setChecking] = useState(false);
    const [connecting, setConnecting] = useState(false);

    // load reports and connection
    async function load() {
        try {
            const [reportData, connectionData] = await Promise.all([
                getPhishing(),
                getEmailConnection(),
            ]);
            setReports(reportData);
            setConnection(connectionData);
        } catch (error) {
            setMessage(error.message);
        }
    }

    useEffect(() => {
        load();
        const params = new URLSearchParams(window.location.search);
        if (params.get("email") === "connected") {
            setMessage("Email connected. Tap Check my email now.");
        }
        if (params.get("email") === "failed") {
            setMessage("Email connect failed. Try again.");
        }
    }, []);

    // connect gmail
    async function handleConnect() {
        setConnecting(true);
        setMessage("");
        try {
            const data = await getConnectUrl();
            window.location.href = data.url;
        } catch (error) {
            setMessage(error.message);
            setConnecting(false);
        }
    }

    // check mailbox now
    async function handleCheck() {
        setChecking(true);
        setMessage("");
        try {
            const result = await checkPhishing();
            setMessage(`Checked. ${result.saved} new emails saved.`);
            await load();
        } catch (error) {
            setMessage(error.message);
        }
        setChecking(false);
    }

    return (
        <div className="mx-auto max-w-3xl">
            <h1 className="mb-1 text-2xl font-bold">Phishing</h1>
            <p className="mb-4 text-slate-400">
                WatchTower checks your inbox for phishing emails.
            </p>

            <div className="mb-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
                {connection && connection.connected ? (
                    <div>
                        <h2 className="mb-1 text-lg font-semibold">
                            Email connected
                        </h2>
                        <p className="mb-3 text-slate-400">{connection.email}</p>
                        <button
                            onClick={handleCheck}
                            disabled={checking}
                            className="rounded-lg bg-blue-600 px-4 py-2 font-semibold hover:bg-blue-500 disabled:opacity-50"
                        >
                            {checking ? "Checking..." : "Check my email now"}
                        </button>
                        <button
                            onClick={handleConnect}
                            disabled={connecting}
                            className="ml-2 rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800 disabled:opacity-50"
                        >
                            {connecting ? "Opening Google..." : "Reconnect email"}
                        </button>
                    </div>
                ) : (
                    <div>
                        <h2 className="mb-1 text-lg font-semibold">
                            Connect your email
                        </h2>
                        <p className="mb-3 text-slate-400">
                            Sign in with Google and approve read access.
                            WatchTower never sees your password.
                        </p>
                        <button
                            onClick={handleConnect}
                            disabled={connecting}
                            className="rounded-lg bg-blue-600 px-4 py-2 font-semibold hover:bg-blue-500 disabled:opacity-50"
                        >
                            {connecting ? "Opening Google..." : "Connect your email"}
                        </button>
                    </div>
                )}
                {message && <p className="mt-3 text-slate-300">{message}</p>}
            </div>

            {reports.length === 0 && (
                <p className="text-slate-400">No emails checked yet.</p>
            )}
            <div className="grid gap-4">
                {reports.map((report) => (
                    <div
                        key={report.id}
                        className="rounded-xl border border-slate-800 bg-slate-900 p-5"
                    >
                        <div className="mb-1 flex flex-wrap items-center gap-3">
                            <span
                                className={`font-bold ${verdictColor(report.verdict)}`}
                            >
                                {report.verdict || "not judged"}
                            </span>
                            {report.confidence != null && (
                                <span className="text-sm text-slate-400">
                                    {report.confidence}% confidence
                                </span>
                            )}
                        </div>
                        <div className="font-semibold">{report.subject}</div>
                        <div className="text-sm text-slate-400">{report.sender}</div>
                        {report.summary && (
                            <p className="mt-2 text-slate-300">{report.summary}</p>
                        )}
                        {report.findings && report.findings.length > 0 && (
                            <ul className="mt-2 list-disc pl-5 text-sm text-slate-400">
                                {report.findings.map((finding, index) => (
                                    <li key={index}>
                                        {finding.check}: {finding.detail}
                                    </li>
                                ))}
                            </ul>
                        )}
                    </div>
                ))}
            </div>
        </div>
    );
}