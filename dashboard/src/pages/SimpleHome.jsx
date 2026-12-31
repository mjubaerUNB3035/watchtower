// dashboard/src/pages/SimpleHome.jsx
import { useEffect, useState } from "react";
import { getAlerts, getDevices, getMe, getPhishing } from "../api";

// simple home page
export default function SimpleHome() {
    const [account, setAccount] = useState(null);
    const [devices, setDevices] = useState([]);
    const [alerts, setAlerts] = useState([]);
    const [phishing, setPhishing] = useState([]);
    const [errors, setErrors] = useState([]);
    const [loaded, setLoaded] = useState(false);

    // load client info together
    useEffect(() => {
        async function load() {
            const results = await Promise.allSettled([
                getMe(),
                getDevices(),
                getAlerts(),
                getPhishing(),
            ]);
            const problems = [];
            const names = ["account", "devices", "alerts", "phishing"];
            results.forEach((result, index) => {
                if (result.status === "rejected") {
                    problems.push(names[index] + ": " + result.reason.message);
                }
            });
            if (results[0].status === "fulfilled") {
                setAccount(results[0].value);
            }
            if (results[1].status === "fulfilled") {
                setDevices(results[1].value);
            }
            if (results[2].status === "fulfilled") {
                setAlerts(results[2].value);
            }
            if (results[3].status === "fulfilled") {
                setPhishing(results[3].value);
            }
            setErrors(problems);
            setLoaded(true);
        }
        load();
    }, []);

    const caught = phishing.filter(
        (report) => report.verdict === "phishing"
    ).length;
    const nothingConnected = devices.length === 0 && phishing.length === 0;
    const score = nothingConnected ? 0 : alerts.length > 0 ? 72 : 98;

    return (
        <div className="mx-auto max-w-6xl">
            <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight">Home</h1>
                    {account && (
                        <p className="mt-1 text-sm text-slate-400">
                            Signed in as {account.email}
                        </p>
                    )}
                </div>
                <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 py-1 text-sm font-semibold text-emerald-300">
                    {loaded ? "Live protection" : "Loading"}
                </span>
            </div>

            {errors.length > 0 && (
                <div className="mb-4 rounded-2xl border border-red-900 bg-red-950 p-4 text-red-200">
                    <p className="font-semibold">Some info did not load:</p>
                    {errors.map((error) => (
                        <p key={error} className="text-sm">
                            {error}
                        </p>
                    ))}
                </div>
            )}

            <section className="mb-5 overflow-hidden rounded-3xl border border-slate-800 bg-gradient-to-br from-slate-900 via-slate-900 to-emerald-950 p-6 shadow-2xl lg:p-8">
                <div className="grid items-center gap-6 lg:grid-cols-[220px_1fr]">
                    <div className="mx-auto flex h-44 w-44 items-center justify-center rounded-full border-8 border-emerald-400/80 bg-slate-950/70 shadow-[0_0_45px_rgba(52,211,153,0.25)]">
                        <div className="text-center">
                            <div className="text-5xl font-bold">{loaded ? score : "..."}</div>
                            <div className="text-xs font-semibold uppercase tracking-widest text-slate-400">
                                Protection
                            </div>
                        </div>
                    </div>
                    <div>
                        {!loaded && (
                            <>
                                <h2 className="text-3xl font-bold">Loading your protection</h2>
                                <p className="mt-2 max-w-2xl text-slate-400">
                                    First load can take a minute while services wake up.
                                </p>
                            </>
                        )}
                        {loaded && nothingConnected && (
                            <>
                                <h2 className="text-3xl font-bold">Let us get you protected</h2>
                                <p className="mt-2 max-w-2xl text-slate-400">
                                    Nothing is connected yet. Connect a device or check your
                                    email, and WatchTower starts watching.
                                </p>
                            </>
                        )}
                        {loaded && !nothingConnected && alerts.length === 0 && (
                            <>
                                <h2 className="text-3xl font-bold">You are protected</h2>
                                <p className="mt-2 max-w-2xl text-slate-400">
                                    No alerts need your attention right now. Your device and
                                    email checks are active.
                                </p>
                            </>
                        )}
                        {loaded && alerts.length > 0 && (
                            <>
                                <h2 className="text-3xl font-bold">
                                    {alerts.length} alert(s) need a look
                                </h2>
                                <p className="mt-2 max-w-2xl text-slate-400">
                                    Switch to Analyst view to see what happened and finish the
                                    review.
                                </p>
                            </>
                        )}
                        <div className="mt-5 flex flex-wrap gap-2 text-sm">
                            <span className="rounded-full bg-slate-950/70 px-3 py-1 text-slate-200">
                                Device: {devices.length} connected
                            </span>
                            <span className="rounded-full bg-slate-950/70 px-3 py-1 text-slate-200">
                                Email: {phishing.length} checked
                            </span>
                            <span className="rounded-full bg-slate-950/70 px-3 py-1 text-slate-200">
                                Alerts: {alerts.length}
                            </span>
                        </div>
                    </div>
                </div>
            </section>

            <section className="grid gap-4 md:grid-cols-3">
                <div className="rounded-3xl border border-slate-800 bg-slate-900 p-6">
                    <div className="text-sm font-semibold uppercase tracking-widest text-slate-500">
                        Devices watched
                    </div>
                    <div className="mt-3 text-5xl font-bold">{devices.length}</div>
                    <div className="mt-3 space-y-1 text-sm text-slate-300">
                        {devices.length === 0 && <p>No device connected yet</p>}
                        {devices.map((device) => (
                            <p key={device.id}>{device.host}</p>
                        ))}
                    </div>
                </div>
                <div className="rounded-3xl border border-slate-800 bg-slate-900 p-6">
                    <div className="text-sm font-semibold uppercase tracking-widest text-slate-500">
                        Alerts
                    </div>
                    <div className="mt-3 text-5xl font-bold">{alerts.length}</div>
                    <p className="mt-3 text-sm text-slate-300">
                        {alerts.length === 0
                            ? "Nothing needs attention"
                            : "Needs analyst review"}
                    </p>
                </div>
                <div className="rounded-3xl border border-slate-800 bg-slate-900 p-6">
                    <div className="text-sm font-semibold uppercase tracking-widest text-slate-500">
                        Phishing caught
                    </div>
                    <div className="mt-3 text-5xl font-bold">{caught}</div>
                    <p className="mt-3 text-sm text-slate-300">
                        {phishing.length} email(s) checked
                    </p>
                </div>
            </section>
        </div>
    );
}