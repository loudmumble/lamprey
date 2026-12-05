import {useState, useEffect} from 'react';
import './style.css';
import {AnalyzePCAP, SelectPCAPFile, ListInterfaces, StartSniffing, StopSniffing} from "../wailsjs/go/main/App";
import {EventsOn, EventsOff} from "../wailsjs/runtime/runtime";

interface Threat {
    signature_name: string;
    severity: string;
    description: string;
    offset: number;
}

interface Packet {
    timestamp: number;
    src_ip: string;
    dst_ip: string;
    protocol: string;
    raw_length: number;
    threats?: Threat[];
}

interface Report {
    title: string;
    generated_at: string;
    packet_count: number;
    duration_seconds: number;
    sections: {
        title: string;
        count: number;
        summary: string;
        data: any[];
    }[];
}

function App() {
    const [report, setReport] = useState<Report | null>(null);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [isSniffing, setIsSniffing] = useState(false);
    const [interfaces, setInterfaces] = useState<string[]>([]);
    const [selectedIface, setSelectedIface] = useState("");
    const [livePackets, setLivePackets] = useState<Packet[]>([]);
    const [alerts, setAlerts] = useState<Threat[]>([]);

    useEffect(() => {
        ListInterfaces().then(setInterfaces).catch(console.error);

        EventsOn("packet_received", (pkt: Packet) => {
            setLivePackets(prev => [pkt, ...prev].slice(0, 50));
        });

        EventsOn("security_alert", (alert: Threat) => {
            setAlerts(prev => [alert, ...prev].slice(0, 10));
        });

        EventsOn("sniffing_error", (msg: string) => {
            setError(msg);
            setIsSniffing(false);
        });

        return () => {
            EventsOff("packet_received");
            EventsOff("security_alert");
            EventsOff("sniffing_error");
        };
    }, []);

    const toggleSniffing = async () => {
        if (isSniffing) {
            await StopSniffing();
            setIsSniffing(false);
        } else {
            if (!selectedIface) {
                setError("Please select an interface first");
                return;
            }
            setError(null);
            try {
                await StartSniffing(selectedIface);
                setIsSniffing(true);
                setReport(null);
            } catch (err: any) {
                setError(err.toString());
            }
        }
    };

    const handleOpenPCAP = async () => {
        setError(null);
        try {
            const path = await SelectPCAPFile();
            if (!path) return;
            setLoading(true);
            const result = await AnalyzePCAP(path);
            setReport(result as Report);
        } catch (err: any) {
            setError(err.toString());
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="min-h-screen p-8 text-slate-100">
            <header className="flex justify-between items-center mb-12">
                <div>
                    <h1 className="text-4xl font-bold tracking-tight accent-gradient bg-clip-text text-transparent">
                        Lamprey
                    </h1>
                    <p className="text-slate-400 mt-2">Real-time PCAP Analysis & IDS Engine</p>
                </div>
                <div className="flex gap-4">
                    <select 
                        className="bg-slate-800 border border-slate-700 rounded-lg px-4 text-sm"
                        value={selectedIface}
                        onChange={(e) => setSelectedIface(e.target.value)}
                    >
                        <option value="">Select Interface</option>
                        {interfaces.map(i => <option key={i} value={i}>{i}</option>)}
                    </select>
                    <button 
                        className={`btn-premium ${isSniffing ? 'bg-red-500/20 border-red-500/50 text-red-400' : 'bg-green-500/10 border-green-500/30 text-green-400'}`}
                        onClick={toggleSniffing}
                    >
                        {isSniffing ? "Stop Sniffing" : "Live Sniff"}
                    </button>
                    <button
                        className="btn-premium cursor-pointer inline-block"
                        onClick={handleOpenPCAP}
                        disabled={loading}
                    >
                        {loading ? "Analyzing..." : "Open PCAP"}
                    </button>
                </div>
            </header>

            {error && (
                <div className="premium-card p-4 mb-6 border-red-500/50 bg-red-500/10 text-red-200 flex justify-between items-center">
                    <span>{error}</span>
                    <button className="text-xs underline ml-4" onClick={() => setError(null)}>Dismiss</button>
                </div>
            )}

            {alerts.length > 0 && (
                <div className="space-y-2 mb-8">
                    {alerts.map((alert, i) => (
                        <div key={i} className="premium-card p-4 border-red-500/50 bg-red-500/10 animate-pulse">
                            <div className="flex justify-between items-center">
                                <span className="font-bold text-red-400">🚨 {alert.signature_name}</span>
                                <span className="text-xs uppercase bg-red-500 text-white px-2 py-0.5 rounded">{alert.severity}</span>
                            </div>
                            <p className="text-sm text-red-200/70 mt-1">{alert.description}</p>
                        </div>
                    ))}
                </div>
            )}

            {isSniffing ? (
                <div className="premium-card overflow-hidden">
                    <div className="px-6 py-4 border-b border-slate-700/50 bg-slate-800/30">
                        <h3 className="font-bold text-lg">Live Traffic Monitor</h3>
                    </div>
                    <div className="p-0 max-h-[500px] overflow-y-auto">
                        <table className="w-full text-sm text-left">
                            <thead className="sticky top-0 bg-slate-900 border-b border-slate-700">
                                <tr className="text-xs uppercase text-slate-400">
                                    <th className="px-6 py-3">Source</th>
                                    <th className="px-6 py-3">Destination</th>
                                    <th className="px-6 py-3">Proto</th>
                                    <th className="px-6 py-3">Size</th>
                                    <th className="px-6 py-3">Status</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-700/30">
                                {livePackets.map((pkt, i) => (
                                    <tr key={i} className={`hover:bg-white/5 ${pkt.threats ? 'bg-red-500/10' : ''}`}>
                                        <td className="px-6 py-3 font-mono">{pkt.src_ip}</td>
                                        <td className="px-6 py-3 font-mono">{pkt.dst_ip}</td>
                                        <td className="px-6 py-3"><span className="px-2 py-0.5 bg-slate-700 rounded text-xs">{pkt.protocol}</span></td>
                                        <td className="px-6 py-3">{pkt.raw_length} B</td>
                                        <td className="px-6 py-3 font-bold text-green-400">
                                            {pkt.threats ? <span className="text-red-400">MALICIOUS</span> : "CLEAN"}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </div>
            ) : report ? (
                <div className="space-y-8 animate-in fade-in slide-in-from-bottom-4 duration-700">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                        <div className="premium-card p-6">
                            <p className="text-slate-400 text-sm uppercase tracking-wider mb-1">Packets</p>
                            <p className="text-3xl font-bold">{report.packet_count.toLocaleString()}</p>
                        </div>
                        <div className="premium-card p-6">
                            <p className="text-slate-400 text-sm uppercase tracking-wider mb-1">Duration</p>
                            <p className="text-3xl font-bold">{report.duration_seconds.toFixed(2)}s</p>
                        </div>
                        <div className="premium-card p-6">
                            <p className="text-slate-400 text-sm uppercase tracking-wider mb-1">Generated</p>
                            <p className="text-xl font-bold mt-2">{new Date(report.generated_at).toLocaleTimeString()}</p>
                        </div>
                    </div>

                    {report.sections.map((section, idx) => (
                        <div key={idx} className="premium-card overflow-hidden">
                            <div className="px-6 py-4 border-b border-slate-700/50 bg-slate-800/30 flex justify-between items-center">
                                <h3 className="font-bold text-lg">{section.title}</h3>
                                <span className="bg-accent/10 text-accent text-xs px-2 py-1 rounded-full border border-accent/20">
                                    {section.count} items
                                </span>
                            </div>
                            <div className="p-0 overflow-x-auto">
                                <table className="w-full text-sm text-left">
                                    <thead className="text-xs uppercase bg-slate-900/40 text-slate-400">
                                        <tr>
                                            {section.data.length > 0 && Object.keys(section.data[0]).map(key => (
                                                <th key={key} className="px-6 py-3 font-medium">{key}</th>
                                            ))}
                                        </tr>
                                    </thead>
                                    <tbody className="divide-y divide-slate-700/30">
                                        {section.data.map((row, i) => {
                                            const cols = Object.keys(section.data[0]);
                                            return (
                                                <tr key={i} className="hover:bg-white/5 transition-colors">
                                                    {cols.map((col, j) => {
                                                        const val = row[col];
                                                        return (
                                                            <td key={j} className="px-6 py-4 truncate max-w-xs">
                                                                {typeof val === 'string' && val.includes('secret') ? (
                                                                    <span className="bg-red-500/20 text-red-300 px-2 py-0.5 rounded border border-red-500/30">
                                                                        {val}
                                                                    </span>
                                                                ) : val?.toString()}
                                                            </td>
                                                        );
                                                    })}
                                                </tr>
                                            );
                                        })}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    ))}
                </div>
            ) : (
                <div className="premium-card p-20 flex flex-col items-center justify-center border-dashed border-2 border-slate-700">
                    <div className="text-6xl mb-6">🔍</div>
                    <h2 className="text-2xl font-semibold mb-2">No Capture Loaded</h2>
                    <p className="text-slate-400 text-center max-w-md">
                        Drag and drop a .pcap file here, or select an interface and click "Live Sniff" to analyze real-time traffic.
                    </p>
                </div>
            )}
        </div>
    );
}

export default App;
