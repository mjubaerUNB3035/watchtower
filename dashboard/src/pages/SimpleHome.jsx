// dashboard/src/pages/SimpleHome.jsx
import { useEffect, useState } from "react";
import { getAlerts, getDevices, getMe, getPhishing } from "../api";

// simple home page
export default function SimpleHome({ onNavigate }) {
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

    return (
        <div className="mx-auto max-w-3xl">
            <h1 className="mb-1 text-2xl font-bold">Home</h1>
            {account && (
                <p className="mb-4 text-sm text-slate-400">
                    Signed in as {account.email}
                </p>
            )}

            {errors.length > 0 && (
                <div className="mb-4 rounded-xl border border-red-900 bg-red-950 p-4 text-red-200">
                    <p className="font-semibold">Some info did not load:</p>
                    {errors.map((error) => (
                        <p key={error} className="text-sm">
                            {error}
                        </p>
                    ))}
                </div>
            )}

            <div className="mb-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
                {!loaded && (
                    <p className="text-slate-400">
                        Loading your protection status. First load can take a minute.
                    </p>
                )}
                {loaded && nothingConnected && (
                    <div>
                        <h2 className="mb-1 text-xl font-semibold">
                            Let us get you protected
                        </h2>
                        <p className="text-slate-400">
                            Nothing is connected yet. Connect a device or check
                            your email, and WatchTower starts watching.
                        </p>
                    </div>
                )}
                {loaded && !nothingConnected && alerts.length === 0 && (
                    <div>
                        <h2 className="mb-1 text-xl font-semibold">
                            You are protected
                        </h2>
                        <p className="text-slate-400">
                            No alerts need your attention right now.
                        </p>
                    </div>
                )}
                {loaded && alerts.length > 0 && (
                    <div>
                        <h2 className="mb-1 text-xl font-semibold">
                            {alerts.length} alert(s) need a look
                        </h2>
                        <p className="text-slate-400">
                            Switch to Analyst view to see what happened.
                        </p>
                    </div>
                )}
            </div>

            <div className="mb-4 grid gap-4 sm:grid-cols-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                    <div className="text-3xl font-bold">{devices.length}</div>
                    <div className="mt-1 text-sm text-slate-400">
                        device(s) being watched
                    </div>
                    {devices.map((device) => (
                        <div key={device.id} className="mt-1 text-sm text-slate-300">
                            {device.host}
                        </div>
                    ))}
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                    <div className="text-3xl font-bold">{alerts.length}</div>
                    <div className="mt-1 text-sm text-slate-400">
                        alert(s) needing attention
                    </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                    <div className="text-3xl font-bold">{caught}</div>
                    <div className="mt-1 text-sm text-slate-400">
                        phishing email(s) caught
                    </div>
                    <div className="mt-1 text-sm text-slate-300">
                        {phishing.length} email(s) checked
                    </div>
                </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                <h2 className="mb-3 text-lg font-semibold">
                    What do you want to do?
                </h2>
                <div className="flex flex-wrap gap-3">
                    <button
                        onClick={() => onNavigate("phishing")}
                        className="rounded-lg bg-blue-600 px-4 py-2 font-semibold hover:bg-blue-500"
                    >
                        Check my email
                    </button>
                    <button
                        onClick={() => onNavigate("checker")}
                        className="rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800"
                    >
                        Check a website
                    </button>
                    <button
                        onClick={() => onNavigate("connect")}
                        className="rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800"
                    >
                        Connect a device
                    </button>
                    <button
                        onClick={() => onNavigate("devices")}
                        className="rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800"
                    >
                        See my devices
                    </button>
                </div>
            </div>
        </div>
    );
}