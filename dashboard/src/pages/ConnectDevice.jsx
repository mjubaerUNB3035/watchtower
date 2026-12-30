// dashboard/src/pages/ConnectDevice.jsx
import { useEffect, useState } from "react";
import { createDeviceKey, getDevices } from "../api";

// connect a device page
export default function ConnectDevice() {
    const [deviceKey, setDeviceKey] = useState("");
    const [devices, setDevices] = useState([]);
    const [message, setMessage] = useState("");
    const [creating, setCreating] = useState(false);

    // load devices
    async function loadDevices() {
        try {
            const data = await getDevices();
            setDevices(data);
        } catch (error) {
            setMessage(error.message);
        }
    }

    useEffect(() => {
        loadDevices();
        const timer = setInterval(loadDevices, 5000);
        return () => clearInterval(timer);
    }, []);

    // create key
    async function handleCreate() {
        setCreating(true);
        setMessage("");
        try {
            const key = await createDeviceKey();
            setDeviceKey(key);
        } catch (error) {
            setMessage(error.message);
        }
        setCreating(false);
    }

    // copy text
    async function copyText(text, label) {
        await navigator.clipboard.writeText(text);
        setMessage(label + " copied.");
    }

    const windowsCommand = deviceKey
        ? `$env:DEVICE_KEY = "${deviceKey}"\npython -m collectors.windows_auth`
        : "";
    const linuxCommand = deviceKey
        ? `export DEVICE_KEY=${deviceKey}\npython collectors/linux_live.py`
        : "";

    return (
        <div className="mx-auto max-w-3xl">
            <h1 className="mb-1 text-2xl font-bold">Connect a device</h1>
            <p className="mb-4 text-slate-400">
                Add your computer so WatchTower can watch it for login attacks.
            </p>

            <div className="mb-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
                <h2 className="mb-1 text-lg font-semibold">
                    Step 1: create your device key
                </h2>
                <p className="mb-3 text-slate-400">
                    Shown once. Copy it now, do not share it.
                </p>
                <button
                    onClick={handleCreate}
                    disabled={creating}
                    className="rounded-lg bg-blue-600 px-4 py-2 font-semibold hover:bg-blue-500 disabled:opacity-50"
                >
                    {creating ? "Creating..." : "Create device key"}
                </button>
                {deviceKey && (
                    <div className="mt-3">
                        <div className="break-all rounded-lg bg-slate-950 p-3 font-mono text-sm">
                            {deviceKey}
                        </div>
                        <button
                            onClick={() => copyText(deviceKey, "Key")}
                            className="mt-2 rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800"
                        >
                            Copy key
                        </button>
                    </div>
                )}
            </div>

            <div className="mb-4 rounded-xl border border-slate-800 bg-slate-900 p-5">
                <h2 className="mb-1 text-lg font-semibold">
                    Step 2: run WatchTower on that computer
                </h2>
                <p className="mb-3 text-slate-400">
                    Windows: open PowerShell as administrator, paste these
                    two lines, press Enter. Keep the window open.
                </p>
                <div className="whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-3 font-mono text-sm">
                    {windowsCommand || "Create a key first."}
                </div>
                {deviceKey && (
                    <button
                        onClick={() => copyText(windowsCommand, "Windows command")}
                        className="mt-2 rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800"
                    >
                        Copy Windows command
                    </button>
                )}
                <p className="mb-3 mt-5 text-slate-400">
                    Linux: paste these two lines in terminal.
                </p>
                <div className="whitespace-pre-wrap break-all rounded-lg bg-slate-950 p-3 font-mono text-sm">
                    {linuxCommand || "Create a key first."}
                </div>
                {deviceKey && (
                    <button
                        onClick={() => copyText(linuxCommand, "Linux command")}
                        className="mt-2 rounded-lg border border-slate-700 px-4 py-2 font-semibold hover:bg-slate-800"
                    >
                        Copy Linux command
                    </button>
                )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900 p-5">
                <h2 className="mb-2 text-lg font-semibold">
                    Step 3: watch it connect
                </h2>
                {devices.length === 0 && (
                    <p className="text-slate-400">Waiting for your first device...</p>
                )}
                {devices.map((device) => (
                    <div
                        key={device.id}
                        className="flex flex-wrap items-center justify-between gap-2 py-1"
                    >
                        <span className="font-semibold">{device.host}</span>
                        <span className="text-sm text-slate-400">
                            connected, last heard from {device.last_seen}
                        </span>
                    </div>
                ))}
                {message && <p className="mt-3 text-slate-300">{message}</p>}
            </div>
        </div>
    );
}