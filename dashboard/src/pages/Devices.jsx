// src/pages/Devices.jsx
// this account's devices, from the devices service

import { useEffect, useState } from "react";
import { getDevices } from "../api";

export default function Devices() {
    const [devices, setDevices] = useState(null);
    const [error, setError] = useState("");

    useEffect(() => {
        getDevices()
            .then(setDevices)
            .catch(() => setError("Could not load devices."));
    }, []);

    if (error) {
        return <p className="text-red-400">{error}</p>;
    }
    if (devices === null) {
        return <p>Loading...</p>;
    }
    return (
        <div>
            <h2 className="mb-4 text-lg font-semibold">Devices</h2>
            {devices.length === 0 && (
                <p>No devices yet. A device appears here after its first send.</p>
            )}
            {devices.length > 0 && (
                <table className="w-full text-left">
                    <thead>
                        <tr className="border-b border-slate-800">
                            <th className="px-3 py-2">Host</th>
                            <th className="px-3 py-2">First seen</th>
                            <th className="px-3 py-2">Last seen</th>
                        </tr>
                    </thead>
                    <tbody>
                        {devices.map((d) => (
                            <tr key={d.id} className="border-b border-slate-900">
                                <td className="px-3 py-2">{d.host}</td>
                                <td className="px-3 py-2">{new Date(d.first_seen).toLocaleString()}</td>
                                <td className="px-3 py-2">{new Date(d.last_seen).toLocaleString()}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            )}
        </div>
    );
}