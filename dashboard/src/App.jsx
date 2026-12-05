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
import { getToken, logout } from "./api";



// sidebar pages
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
    // current page, and the alert opened from the queue
    const [page, setPage] = useState("overview");
    const [selectedAlert, setSelectedAlert] = useState(null);
    // signed in when a login token is saved
    const [signedIn, setSignedIn] = useState(!!getToken());

    // open one alert in the detail page
    function openAlert(id) {
        setSelectedAlert(id);
        setPage("detail");
    }

    // after a good login, open the overview with the token in place
    function handleLogin() {
        setSignedIn(true);
        setPage("overview");
    }

    // sign out, drop the token, back to the open view
    function handleLogout() {
        logout();
        setSignedIn(false);
        setPage("overview");
    }

    // no token saved: the login page is the front door
    if (!signedIn) {
        return (
            <div className="min-h-screen bg-slate-950 text-slate-100">
                <Login onLogin={handleLogin} />
            </div>
        );
    }

    return (
        <div className="flex min-h-screen bg-slate-950 text-slate-100">
            <aside className="w-56 shrink-0 border-r border-slate-800 p-4">
                <h1 className="mb-6 text-xl font-bold">WatchTower</h1>
                <nav className="space-y-1">
                    {PAGES.map((p) => (
                        <button
                            key={p.id}
                            onClick={() => setPage(p.id)}
                            className={`block w-full rounded px-3 py-2 text-left ${page === p.id
                                ? "bg-slate-800 font-semibold"
                                : "hover:bg-slate-900"
                                }`}
                        >
                            {p.label}
                        </button>
                    ))}
                </nav>
                {signedIn ? (
                    <button
                        onClick={handleLogout}
                        className="mt-6 block w-full rounded px-3 py-2 text-left hover:bg-slate-900"
                    >
                        Sign out
                    </button>
                ) : (
                    <button
                        onClick={() => setPage("login")}
                        className="mt-6 block w-full rounded px-3 py-2 text-left hover:bg-slate-900"
                    >
                        Sign in
                    </button>
                )}
            </aside>
            <main className="flex-1 p-6">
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