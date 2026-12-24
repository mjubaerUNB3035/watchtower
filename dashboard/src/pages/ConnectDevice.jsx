// dashboard/src/pages/ConnectDevice.jsx
import { useEffect, useState } from "react";
import { createDeviceKey, getDevices } from "../api";

// connect a device page
export default function ConnectDevice() {
    const [key, setKey] = useState("");
    const [message, setMessage] = useState("");
    const [devices, setDevices] = useState([]);
    const [busy, setBusy] = useState(false);

    // load devices
    async function load() {
        try {
            const data = await getDevices();
            setDevices(data);
        } catch (error) {
            setDevices([]);
        }
    }

    // poll devices
    useEffect(() => {
        load();
        const timer = setInterval(load, 5000);
        return () => clearInterval(timer);
    }, []);

    // create key
    async function makeKey() {
        setBusy(true);
        setMessage("");
        try {
            const newKey = await createDeviceKey();
            setKey(newKey);
        } catch (error) {
            setMessage(error.message);
        }
        setBusy(false);
    }

    // copy key
    async function copyKey() {
        await navigator.clipboard.writeText(key);
        setMessage("Key copied.");
    }

    return (
        <div className="mx-auto max-w-3xl">
            <h1 className="mb-2 text-2xl font-bold">Connect a device</h1>
            <p className="mb-4 text-slate-400">
                Add a computer so WatchTower can watch it for login attacks.
                It takes about two minutes.
            </p>

            <div className="mb-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
                <h2 className="mb-1 text-lg font-semibold">
                    Step 1: create your device key
                </h2>
                <p className="mb-3 text-slate-400">
                    The key links the computer to your account.
                    It is shown once, so copy it now.
                </p>
                <button
                    onClick={makeKey}
                    disabled={busy}
                    className="rounded-lg bg-blue-600 px-4 py-2 font-semibold hover:bg-blue-500 disabled:opacity-50"
                >
                    {busy ? "Creating..." : "Create device key"}
                </button>
                {key && (
                    <div className="mt-3">
                        <code className="block break-all rounded-lg border border-slate-700 bg-slate-950 p-3 text-sm">
                            {key}
                        </code>
                        <button
                            onClick={copyKey}
                            className="mt-2 rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800"
                        >
                            Copy key
                        </button>
                    </div>
                )}
                {message && <p className="mt-2 text-slate-300">{message}</p>}
            </div>

            <div className="mb-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
                <h2 className="mb-1 text-lg font-semibold">
                    Step 2: run the collector on that computer
                </h2>
                <p className="mb-3 text-slate-400">
                    On the Linux computer you want watched, run:
                </p>
                <code className="mb-2 block break-all rounded-lg border border-slate-700 bg-slate-950 p-3 text-sm">
                    export DEVICE_KEY={key || "paste-your-key-here"}
                </code>
                <code className="block rounded-lg border border-slate-700 bg-slate-950 p-3 text-sm">
                    python collectors/linux_live.py
                </code>
                <p className="mt-3 text-slate-400">
                    Keep it running. It sends login events to your account
                    and registers the device by itself.
                </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                <h2 className="mb-2 text-lg font-semibold">
                    Step 3: watch it connect
                </h2>
                {devices.length === 0 && (
                    <p className="text-slate-400">
                        Waiting for your first device...
                    </p>
                )}
                {devices.map((device) => (
                    <div
                        key={device.id}
                        className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 py-2 last:border-b-0"
                    >
                        <strong>{device.host}</strong>
                        <span className="text-sm text-slate-400">
                            connected, last heard from {device.last_seen}
                        </span>
                    </div>
                ))}
            </div>
        </div>
    );
}