import { useEffect, useState } from "react";
import { getPhishing, checkPhishing } from "../api";

// verdict color
function verdictClass(verdict) {
    if (verdict === "phishing") return "text-red-600";
    if (verdict === "suspicious") return "text-amber-600";
    return "text-green-600";
}

// Phishing page
export default function Phishing() {
    const [reports, setReports] = useState([]);
    const [checking, setChecking] = useState(false);
    const [message, setMessage] = useState("");

    // load the reports list
    function load() {
        getPhishing().then(setReports);
    }

    useEffect(() => {
        load();
    }, []);

    // check the connected mailbox now, then reload the list
    async function handleCheck() {
        setChecking(true);
        setMessage("");
        try {
            const result = await checkPhishing();
            setMessage(`Checked. ${result.saved} new emails saved.`);
            load();
        } catch (error) {
            setMessage(error.message);
        }
        setChecking(false);
    }

    return (
        <div className="space-y-4">
            <div className="flex items-center gap-4">
                <button
                    onClick={handleCheck}
                    disabled={checking}
                    className="rounded bg-blue-600 px-4 py-2 font-semibold text-white disabled:opacity-50"
                >
                    {checking ? "Checking..." : "Check my email now"}
                </button>
                {message && <p className="text-sm">{message}</p>}
            </div>
            {reports.length === 0 && (
                <p className="text-sm text-gray-500">No emails checked yet.</p>
            )}
            {reports.map((report) => (
                <div key={report.id} className="border rounded p-4">
                    <h2 className="font-semibold">{report.subject}</h2>
                    <p className="text-sm text-gray-500">
                        {report.sender_name} ({report.sender})
                    </p>
                    <p className={verdictClass(report.verdict)}>
                        {report.verdict || "not judged"} ({report.confidence})
                    </p>
                    <p>{report.summary}</p>
                    <ul className="list-disc ml-5">
                        {report.findings.map((finding, index) => (
                            <li key={index}>
                                {finding.check}: {finding.detail}
                            </li>
                        ))}
                    </ul>
                </div>
            ))}
        </div>
    );
}