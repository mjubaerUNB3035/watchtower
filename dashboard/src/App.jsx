// dashboard/src/App.jsx
import { useEffect, useState } from "react";
import Overview from "./pages/overview";
import AlertDetail from "./pages/AlertDetail";
import AlertQueue from "./pages/AlertQueue";
import Incidents from "./pages/Incidents";
import ShiftLog from "./pages/ShiftLog";
import Hosts from "./pages/Hosts";
import Scanner from "./pages/Scanner";
import Phishing from "./pages/Phishing";
import Intel from "./pages/Intel";
import Updates from "./pages/Updates";
import Devices from "./pages/Devices";
import Login from "./pages/Login";
import SimpleHome from "./pages/SimpleHome";
import ConnectDevice from "./pages/ConnectDevice";
import WebsiteChecker from "./pages/WebsiteChecker";
import {
    getDevices,
    getEmailConnection,
    getMe,
    getToken,
    logout,
} from "./api";

// simple pages
const SIMPLE_PAGES = [
    ["home", "Home"],
    ["phishing", "Phishing"],
    ["checker", "Website checker"],
    ["devices", "Devices"],
    ["connect", "Connect a device"],
];

// analyst pages
const ANALYST_PAGES = [
    ["overview", "Overview"],
    ["queue", "Alert queue"],
    ["incidents", "Incidents"],
    ["shift", "Shift log"],
    ["hosts", "Hosts and users"],
    ["devices", "Devices"],
    ["scanner", "Scanner"],
    ["phishing", "Phishing"],
    ["intel", "Intel"],
    ["updates", "Updates"],
];

// quick actions
const QUICK_ACTIONS = [
    ["phishing", "Check my email", "Scan inbox for phishing"],
    ["checker", "Check a website", "Test a suspicious link"],
    ["connect", "Connect a device", "Add laptop or server"],
    ["devices", "See my devices", "Last heard and status"],
];

// app shell
export default function App() {
    const [signedIn, setSignedIn] = useState(Boolean(getToken()));
    const [view, setView] = useState(
        localStorage.getItem("wt_view") || "simple"
    );
    const [page, setPage] = useState("home");
    const [selectedAlert, setSelectedAlert] = useState(null);
    const [deviceCount, setDeviceCount] = useState(null);
    const [emailConnected, setEmailConnected] = useState(null);
    const [emailAddress, setEmailAddress] = useState("");

    // dead token goes back to sign in
    useEffect(() => {
        if (!getToken()) {
            return;
        }
        getMe().catch(() => {
            logout();
            setSignedIn(false);
        });
    }, []);

    // connection status
    useEffect(() => {
        if (!signedIn) {
            return;
        }
        async function loadStatus() {
            try {
                const devices = await getDevices();
                setDeviceCount(devices.length);
            } catch (error) {
                setDeviceCount(null);
            }
            try {
                const connection = await getEmailConnection();
                setEmailConnected(Boolean(connection.connected));
                setEmailAddress(connection.email || "");
            } catch (error) {
                setEmailConnected(null);
                setEmailAddress("");
            }
        }
        loadStatus();
        const timer = setInterval(loadStatus, 30000);
        return () => clearInterval(timer);
    }, [signedIn]);

    // switch view
    function switchView(next) {
        setView(next);
        localStorage.setItem("wt_view", next);
        setPage(next === "simple" ? "home" : "overview");
        setSelectedAlert(null);
    }

    // after a good login, open the simple home
    function handleLogin() {
        setSignedIn(true);
        setView("simple");
        localStorage.setItem("wt_view", "simple");
        setPage("home");
    }

    // sign out
    function handleLogout() {
        logout();
        setSignedIn(false);
    }

    // open one alert
    function openAlert(alertId) {
        setSelectedAlert(alertId);
        setPage("alert");
    }

    // go to page
    function goPage(next) {
        setPage(next);
        setSelectedAlert(null);
    }

    // no token saved: the login page is the front door
    if (!signedIn) {
        return <Login onDone={handleLogin} />;
    }

    const pages = view === "simple" ? SIMPLE_PAGES : ANALYST_PAGES;

    return (
        <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100 md:flex-row">
            <aside className="flex flex-col border-b border-slate-800 p-4 md:sticky md:top-0 md:h-screen md:w-64 md:shrink-0 md:border-b-0 md:border-r">
                <div className="mb-1 text-2xl font-bold">WatchTower</div>
                <p className="mb-4 text-sm text-slate-500">Security command center</p>
                <div className="mb-4 grid grid-cols-2 gap-2">
                    <button
                        onClick={() => switchView("simple")}
                        className={
                            view === "simple"
                                ? "rounded-xl bg-blue-600 px-3 py-2 font-semibold"
                                : "rounded-xl border border-slate-700 px-3 py-2"
                        }
                    >
                        Simple
                    </button>
                    <button
                        onClick={() => switchView("analyst")}
                        className={
                            view === "analyst"
                                ? "rounded-xl bg-blue-600 px-3 py-2 font-semibold"
                                : "rounded-xl border border-slate-700 px-3 py-2"
                        }
                    >
                        Analyst
                    </button>
                </div>
                <nav className="flex gap-2 overflow-x-auto md:flex-col md:overflow-visible">
                    {pages.map(([key, label]) => (
                        <button
                            key={key}
                            onClick={() => goPage(key)}
                            className={
                                page === key
                                    ? "whitespace-nowrap rounded-xl bg-slate-800 px-4 py-3 text-left font-semibold"
                                    : "whitespace-nowrap rounded-xl px-4 py-3 text-left text-slate-300 hover:bg-slate-900"
                            }
                        >
                            {label}
                        </button>
                    ))}
                    <button
                        onClick={handleLogout}
                        className="whitespace-nowrap rounded-xl px-4 py-3 text-left text-slate-300 hover:bg-slate-900"
                    >
                        Sign out
                    </button>
                </nav>

                <div className="mt-4 rounded-2xl border border-slate-800 bg-slate-900 p-4 md:mt-auto">
                    <div className="mb-3 text-xs font-semibold uppercase tracking-widest text-slate-500">
                        Connections
                    </div>
                    <div className="space-y-3 text-sm">
                        <div className="flex items-center justify-between gap-3">
                            <span>Device</span>
                            <span
                                className={
                                    deviceCount > 0
                                        ? "font-semibold text-emerald-300"
                                        : "text-slate-400"
                                }
                            >
                                {deviceCount === null
                                    ? "checking"
                                    : deviceCount > 0
                                        ? deviceCount + " connected"
                                        : "not connected"}
                            </span>
                        </div>
                        <div>
                            <div className="flex items-center justify-between gap-3">
                                <span>Email</span>
                                <span
                                    className={
                                        emailConnected
                                            ? "font-semibold text-emerald-300"
                                            : "text-slate-400"
                                    }
                                >
                                    {emailConnected === null
                                        ? "checking"
                                        : emailConnected
                                            ? "connected"
                                            : "not connected"}
                                </span>
                            </div>
                            {emailAddress && (
                                <div className="mt-1 break-all text-xs text-slate-400">
                                    {emailAddress}
                                </div>
                            )}
                        </div>
                    </div>
                </div>
            </aside>

            <div className="flex min-w-0 flex-1 flex-col">
                <main className="flex-1 p-4 pb-36 md:p-8 md:pb-40">
                    {page === "home" && <SimpleHome />}
                    {page === "phishing" && <Phishing />}
                    {page === "checker" && <WebsiteChecker />}
                    {page === "devices" && <Devices />}
                    {page === "connect" && <ConnectDevice />}
                    {page === "overview" && <Overview />}
                    {page === "queue" && <AlertQueue onSelect={openAlert} />}
                    {page === "alert" && (
                        <AlertDetail
                            alertId={selectedAlert}
                            onBack={() => setPage("queue")}
                        />
                    )}
                    {page === "incidents" && <Incidents />}
                    {page === "shift" && <ShiftLog />}
                    {page === "hosts" && <Hosts />}
                    {page === "scanner" && <Scanner />}
                    {page === "intel" && <Intel />}
                    {page === "updates" && <Updates />}
                </main>

                {view === "simple" && (
                    <footer className="fixed bottom-0 left-0 right-0 z-20 border-t border-slate-800 bg-slate-950/95 p-3 backdrop-blur md:left-64">
                        <div className="mx-auto grid max-w-6xl grid-cols-2 gap-2 lg:grid-cols-4">
                            {QUICK_ACTIONS.map(([key, label, detail]) => (
                                <button
                                    key={key}
                                    onClick={() => goPage(key)}
                                    className={
                                        page === key
                                            ? "rounded-2xl bg-blue-600 p-3 text-left font-semibold"
                                            : "rounded-2xl border border-slate-700 bg-slate-900 p-3 text-left font-semibold hover:bg-slate-800"
                                    }
                                >
                                    {label}
                                    <span className="mt-0.5 hidden text-xs font-normal text-slate-400 lg:block">
                                        {detail}
                                    </span>
                                </button>
                            ))}
                        </div>
                    </footer>
                )}
            </div>
        </div>
    );
}