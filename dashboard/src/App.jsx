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

    // top status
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
            } catch (error) {
                setEmailConnected(null);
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

    // no token saved: the login page is the front door
    if (!signedIn) {
        return <Login onDone={handleLogin} />;
    }

    const pages = view === "simple" ? SIMPLE_PAGES : ANALYST_PAGES;

    return (
        <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100 md:flex-row">
            <aside className="border-b border-slate-800 p-4 md:w-56 md:shrink-0 md:border-b-0 md:border-r">
                <div className="mb-3 text-xl font-bold">WatchTower</div>
                <div className="mb-3 flex gap-2">
                    <button
                        onClick={() => switchView("simple")}
                        className={
                            view === "simple"
                                ? "rounded-lg bg-blue-600 px-3 py-1 font-semibold"
                                : "rounded-lg border border-slate-700 px-3 py-1"
                        }
                    >
                        Simple
                    </button>
                    <button
                        onClick={() => switchView("analyst")}
                        className={
                            view === "analyst"
                                ? "rounded-lg bg-blue-600 px-3 py-1 font-semibold"
                                : "rounded-lg border border-slate-700 px-3 py-1"
                        }
                    >
                        Analyst
                    </button>
                </div>
                <nav className="flex gap-2 overflow-x-auto md:flex-col md:overflow-visible">
                    {pages.map(([key, label]) => (
                        <button
                            key={key}
                            onClick={() => {
                                setPage(key);
                                setSelectedAlert(null);
                            }}
                            className={
                                page === key
                                    ? "whitespace-nowrap rounded-lg bg-slate-800 px-3 py-2 text-left font-semibold"
                                    : "whitespace-nowrap rounded-lg px-3 py-2 text-left text-slate-300 hover:bg-slate-900"
                            }
                        >
                            {label}
                        </button>
                    ))}
                    <button
                        onClick={handleLogout}
                        className="whitespace-nowrap rounded-lg px-3 py-2 text-left text-slate-300 hover:bg-slate-900"
                    >
                        Sign out
                    </button>
                </nav>
            </aside>
            <main className="flex-1 p-4 md:p-6">
                <div className="mx-auto mb-4 flex max-w-3xl flex-wrap gap-2">
                    <span className="rounded-full border border-slate-700 px-3 py-1 text-sm">
                        Device:{" "}
                        {deviceCount === null
                            ? "checking"
                            : deviceCount > 0
                                ? deviceCount + " connected"
                                : "not connected"}
                    </span>
                    <span className="rounded-full border border-slate-700 px-3 py-1 text-sm">
                        Email:{" "}
                        {emailConnected === null
                            ? "checking"
                            : emailConnected
                                ? "connected"
                                : "not connected"}
                    </span>
                </div>
                {page === "home" && <SimpleHome onNavigate={setPage} />}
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
        </div>
    );
}