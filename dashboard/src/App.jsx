// dashboard/src/App.jsx
import { useState } from "react";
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
import { getToken, logout } from "./api";

// simple pages
const SIMPLE_PAGES = [
    { id: "home", label: "Home" },
    { id: "phishing", label: "Phishing" },
    { id: "checker", label: "Website checker" },
    { id: "devices", label: "Devices" },
    { id: "connect", label: "Connect a device" },
];

// analyst pages
const PAGES = [
    { id: "overview", label: "Overview" },
    { id: "queue", label: "Alert queue" },
    { id: "incidents", label: "Incidents" },
    { id: "shift", label: "Shift log" },
    { id: "hosts", label: "Hosts and users" },
    { id: "devices", label: "Devices" },
    { id: "scanner", label: "Scanner" },
    { id: "phishing", label: "Phishing" },
    { id: "intel", label: "Intel" },
    { id: "updates", label: "Updates" },
];

export default function App() {
    // view: simple for clients, analyst for soc work
    const [view, setView] = useState(
        localStorage.getItem("wt_view") || "simple"
    );
    // current page, and the alert opened from the queue
    const [page, setPage] = useState("home");
    const [selectedAlert, setSelectedAlert] = useState(null);
    // signed in when a login token is saved
    const [signedIn, setSignedIn] = useState(!!getToken());

    // switch view, land on its first page
    function switchView(nextView) {
        setView(nextView);
        localStorage.setItem("wt_view", nextView);
        setPage(nextView === "simple" ? "home" : "overview");
    }

    // open one alert in the detail page
    function openAlert(id) {
        setSelectedAlert(id);
        setPage("detail");
    }

    // after a good login, open the simple home
    function handleLogin() {
        setSignedIn(true);
        switchView("simple");
    }

    // sign out, drop the token
    function handleLogout() {
        logout();
        setSignedIn(false);
        setPage("home");
    }

    // no token saved: the login page is the front door
    if (!signedIn) {
        return (
            <div className="min-h-screen bg-slate-950 text-slate-100">
                <Login onLogin={handleLogin} />
            </div>
        );
    }

    const navPages = view === "simple" ? SIMPLE_PAGES : PAGES;

    return (
        <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100 md:flex-row">
            <aside className="shrink-0 border-b border-slate-800 p-4 md:w-56 md:border-b-0 md:border-r">
                <div className="mb-4 flex items-center justify-between gap-3 md:block">
                    <h1 className="text-xl font-bold">WatchTower</h1>
                    {/* simple analyst toggle */}
                    <div className="flex overflow-hidden rounded-full border border-slate-700 md:mt-4">
                        <button
                            onClick={() => switchView("simple")}
                            className={`px-3 py-1 text-sm ${view === "simple"
                                ? "bg-slate-100 font-semibold text-slate-950"
                                : "hover:bg-slate-900"
                                }`}
                        >
                            Simple
                        </button>
                        <button
                            onClick={() => switchView("analyst")}
                            className={`px-3 py-1 text-sm ${view === "analyst"
                                ? "bg-slate-100 font-semibold text-slate-950"
                                : "hover:bg-slate-900"
                                }`}
                        >
                            Analyst
                        </button>
                    </div>
                </div>
                <nav className="flex gap-1 overflow-x-auto md:block md:space-y-1">
                    {navPages.map((p) => (
                        <button
                            key={p.id}
                            onClick={() => setPage(p.id)}
                            className={`whitespace-nowrap rounded px-3 py-2 text-left md:block md:w-full ${page === p.id
                                ? "bg-slate-800 font-semibold"
                                : "hover:bg-slate-900"
                                }`}
                        >
                            {p.label}
                        </button>
                    ))}
                    <button
                        onClick={handleLogout}
                        className="whitespace-nowrap rounded px-3 py-2 text-left hover:bg-slate-900 md:mt-6 md:block md:w-full"
                    >
                        Sign out
                    </button>
                </nav>
            </aside>
            <main className="flex-1 p-4 md:p-6">
                {/* simple home page */}
                {page === "home" && <SimpleHome onNavigate={setPage} />}
                {/* website checker page */}
                {page === "checker" && <WebsiteChecker />}
                {/* connect a device page */}
                {page === "connect" && <ConnectDevice />}
                {/* overview page */}
                {page === "overview" && <Overview />}
                {/* alert queue page */}
                {page === "queue" && <AlertQueue onSelect={openAlert} />}
                {/* alert detail page */}
                {page === "detail" && (
                    <AlertDetail
                        alertId={selectedAlert}
                        onBack={() => setPage("queue")}
                    />
                )}
                {/* incidents page */}
                {page === "incidents" && <Incidents />}
                {/* shift log page */}
                {page === "shift" && <ShiftLog />}
                {/* hosts and users page */}
                {page === "hosts" && <Hosts />}
                {/* devices page */}
                {page === "devices" && <Devices />}
                {/* scanner page */}
                {page === "scanner" && <Scanner />}
                {/* phishing page */}
                {page === "phishing" && <Phishing />}
                {/* intel page */}
                {page === "intel" && <Intel />}
                {/* updates page */}
                {page === "updates" && <Updates />}
            </main>
        </div>
    );
}