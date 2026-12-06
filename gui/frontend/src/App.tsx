import {useState, useEffect, useRef, useMemo} from 'react';
import './style.css';
import {
    AnalyzePCAP,
    SelectPCAPFile,
    ListInterfaces,
    StartSniffing,
    StopSniffing,
    ListSignatures,
    AddSignature,
    RemoveSignature,
    LoadRulesFile,
    ExportReport,
    Signature,
} from '../wailsjs/go/main/App';
import {EventsOn, EventsOff, OnFileDrop, OnFileDropOff} from '../wailsjs/runtime/runtime';

interface Threat {
    id?: number;
    signature_name: string;
    severity: string;
    description: string;
    offset: number;
    src_ip?: string;
    dst_ip?: string;
}

interface Packet {
    id?: number;
    timestamp: number;
    src_ip: string;
    dst_ip: string;
    src_port?: number;
    dst_port?: number;
    flags?: string;
    protocol: string;
    raw_length: number;
    threats?: Threat[];
}

interface ReportSection {
    title: string;
    count: number;
    summary: string;
    data: Record<string, any>[];
}

interface Report {
    title: string;
    generated_at: string;
    packet_count: number;
    duration_seconds: number;
    sections: ReportSection[];
}

function formatCellValue(val: any): string {
    if (val === null || val === undefined) return '';
    if (Array.isArray(val)) {
        return val.map(item => (typeof item === 'object' ? JSON.stringify(item) : String(item))).join(', ');
    }
    if (typeof val === 'object') {
        return JSON.stringify(val);
    }
    return String(val);
}

function severityBadgeClass(sev: string): string {
    switch ((sev || '').toLowerCase()) {
        case 'critical':
            return 'badge badge-critical';
        case 'high':
            return 'badge badge-high';
        case 'medium':
            return 'badge badge-medium';
        case 'low':
            return 'badge badge-low';
        default:
            return 'badge badge-info';
    }
}

function App() {
    const [report, setReport] = useState<Report | null>(null);
    const [currentPcapPath, setCurrentPcapPath] = useState<string>('');
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [statusMsg, setStatusMsg] = useState<string | null>(null);

    const [isSniffing, setIsSniffing] = useState(false);
    const [interfaces, setInterfaces] = useState<string[]>([]);
    const [selectedIface, setSelectedIface] = useState('');
    const [livePackets, setLivePackets] = useState<Packet[]>([]);
    const [alerts, setAlerts] = useState<Threat[]>([]);

    const [searchQuery, setSearchQuery] = useState('');
    const [exportFormat, setExportFormat] = useState('html');
    const [showRules, setShowRules] = useState(false);
    const [signatures, setSignatures] = useState<Signature[]>([]);
    const [newRuleName, setNewRuleName] = useState('');
    const [newRulePattern, setNewRulePattern] = useState('');
    const [newRuleDesc, setNewRuleDesc] = useState('');
    const [newRuleSeverity, setNewRuleSeverity] = useState('high');

    const seqRef = useRef(0);

    const analyzePath = async (path: string) => {
        if (!path) return;
        setError(null);
        setStatusMsg(null);
        setLoading(true);
        try {
            const result = await AnalyzePCAP(path);
            setReport(result as Report);
            setCurrentPcapPath(path);
            setIsSniffing(false);
        } catch (err: any) {
            setError(err?.toString() || 'Failed to analyze PCAP');
        } finally {
            setLoading(false);
        }
    };

    const refreshSignatures = async () => {
        try {
            const list = await ListSignatures();
            setSignatures(Array.isArray(list) ? list : []);
        } catch (err) {
            console.error(err);
        }
    };

    useEffect(() => {
        ListInterfaces()
            .then(list => setInterfaces(Array.isArray(list) ? list : []))
            .catch(console.error);
        refreshSignatures();

        EventsOn('packet_received', (pkt: Packet) => {
            seqRef.current += 1;
            const stamped: Packet = {...pkt, id: seqRef.current};
            setLivePackets(prev => [stamped, ...prev].slice(0, 100));
        });

        EventsOn('security_alert', (alert: Threat) => {
            seqRef.current += 1;
            const stamped: Threat = {...alert, id: seqRef.current};
            setAlerts(prev => [stamped, ...prev].slice(0, 20));
        });

        EventsOn('sniffing_error', (msg: string) => {
            setError(msg);
            setIsSniffing(false);
        });

        OnFileDrop((_x: number, _y: number, paths: string[]) => {
            if (paths && paths.length > 0) {
                const candidate = paths.find(p => /\.(pcap|pcapng)$/i.test(p)) || paths[0];
                analyzePath(candidate);
            }
        }, false);

        return () => {
            EventsOff('packet_received');
            EventsOff('security_alert');
            EventsOff('sniffing_error');
            OnFileDropOff();
        };
    }, []);

    const toggleSniffing = async () => {
        if (isSniffing) {
            await StopSniffing();
            setIsSniffing(false);
        } else {
            if (!selectedIface) {
                setError('Please select a network interface first.');
                return;
            }
            setError(null);
            setStatusMsg(null);
            try {
                setLivePackets([]);
                await StartSniffing(selectedIface);
                setIsSniffing(true);
                setReport(null);
            } catch (err: any) {
                setError(err?.toString() || 'Failed to start live capture');
            }
        }
    };

    const handleOpenPCAP = async () => {
        setError(null);
        try {
            const path = await SelectPCAPFile();
            if (!path) return;
            await analyzePath(path);
        } catch (err: any) {
            setError(err?.toString() || 'Failed to open PCAP dialog');
        }
    };

    const handleExport = async () => {
        if (!currentPcapPath) return;
        setError(null);
        setStatusMsg(null);
        try {
            const saved = await ExportReport(currentPcapPath, exportFormat);
            if (saved) {
                setStatusMsg(`Exported ${exportFormat.toUpperCase()} report to ${saved}`);
            }
        } catch (err: any) {
            setError(err?.toString() || 'Failed to export report');
        }
    };

    const handleAddSignature = async (e: React.FormEvent) => {
        e.preventDefault();
        setError(null);
        try {
            await AddSignature(newRuleName, newRuleDesc, newRulePattern, newRuleSeverity);
            setNewRuleName('');
            setNewRulePattern('');
            setNewRuleDesc('');
            await refreshSignatures();
            setStatusMsg('IDS signature added.');
        } catch (err: any) {
            setError(err?.toString() || 'Failed to add signature');
        }
    };

    const handleRemoveSignature = async (name: string) => {
        try {
            await RemoveSignature(name);
            await refreshSignatures();
        } catch (err: any) {
            setError(err?.toString() || 'Failed to remove signature');
        }
    };

    const handleLoadRulesFile = async () => {
        setError(null);
        try {
            const loaded = await LoadRulesFile();
            if (loaded > 0) {
                await refreshSignatures();
                setStatusMsg(`Loaded ${loaded} signature(s) from rules file.`);
            }
        } catch (err: any) {
            setError(err?.toString() || 'Failed to load rules file');
        }
    };

    const queryLower = searchQuery.trim().toLowerCase();

    const filteredLivePackets = useMemo(() => {
        if (!queryLower) return livePackets;
        return livePackets.filter(p =>
            `${p.src_ip}:${p.src_port ?? ''} ${p.dst_ip}:${p.dst_port ?? ''} ${p.protocol} ${p.flags ?? ''}`
                .toLowerCase()
                .includes(queryLower)
        );
    }, [livePackets, queryLower]);

    const formatEndpoint = (ip?: string, port?: number) => {
        if (!ip) return '-';
        return port ? `${ip}:${port}` : ip;
    };

    return (
        <div className="app-shell">
            <header className="app-header">
                <div>
                    <h1 className="app-title">Lamprey</h1>
                    <p className="app-subtitle">Real-Time Network Traffic Analyzer &amp; IDS</p>
                </div>
                <div className="toolbar">
                    <select
                        className="control-select"
                        value={selectedIface}
                        disabled={isSniffing}
                        onChange={e => setSelectedIface(e.target.value)}
                    >
                        <option value="">Select Interface</option>
                        {interfaces.map(i => (
                            <option key={i} value={i}>{i}</option>
                        ))}
                    </select>
                    <button
                        className={`btn ${isSniffing ? 'btn-danger' : 'btn-success'}`}
                        onClick={toggleSniffing}
                    >
                        {isSniffing ? 'Stop Sniffing' : 'Live Sniff'}
                    </button>
                    <button
                        className="btn btn-primary"
                        onClick={handleOpenPCAP}
                        disabled={loading}
                    >
                        {loading ? 'Analyzing...' : 'Open PCAP'}
                    </button>
                    <button
                        className="btn btn-secondary"
                        onClick={() => {
                            const next = !showRules;
                            setShowRules(next);
                            if (next) refreshSignatures();
                        }}
                    >
                        IDS Rules ({signatures.length})
                    </button>
                </div>
            </header>

            {error && (
                <div className="banner banner-error">
                    <span>{error}</span>
                    <button className="link-btn" onClick={() => setError(null)}>Dismiss</button>
                </div>
            )}

            {statusMsg && (
                <div className="banner banner-info">
                    <span>{statusMsg}</span>
                    <button className="link-btn" onClick={() => setStatusMsg(null)}>Dismiss</button>
                </div>
            )}

            {showRules && (
                <section className="card">
                    <div className="card-header">
                        <div>
                            <h3 className="card-title">IDS Signature Rules</h3>
                            <p className="card-subtitle">Active signatures applied to both live capture and PCAP analysis.</p>
                        </div>
                        <div className="toolbar">
                            <button className="btn btn-secondary btn-xs" onClick={handleLoadRulesFile}>
                                Import Rules File
                            </button>
                            <button className="btn btn-secondary btn-xs" onClick={() => setShowRules(false)}>
                                Close
                            </button>
                        </div>
                    </div>
                    <div className="card-body">
                        <form className="rule-form" onSubmit={handleAddSignature}>
                            <input
                                className="control-input"
                                placeholder="Rule name"
                                value={newRuleName}
                                onChange={e => setNewRuleName(e.target.value)}
                                required
                            />
                            <input
                                className="control-input"
                                placeholder="Literal pattern"
                                value={newRulePattern}
                                onChange={e => setNewRulePattern(e.target.value)}
                                required
                            />
                            <input
                                className="control-input"
                                placeholder="Description (optional)"
                                value={newRuleDesc}
                                onChange={e => setNewRuleDesc(e.target.value)}
                            />
                            <select
                                className="control-select"
                                value={newRuleSeverity}
                                onChange={e => setNewRuleSeverity(e.target.value)}
                            >
                                <option value="low">Low</option>
                                <option value="medium">Medium</option>
                                <option value="high">High</option>
                                <option value="critical">Critical</option>
                            </select>
                            <button className="btn btn-primary" type="submit">Add Rule</button>
                        </form>
                        <div className="table-wrap" style={{maxHeight: '260px'}}>
                            <table className="data-table">
                                <thead>
                                    <tr>
                                        <th>Name</th>
                                        <th>Severity</th>
                                        <th>Description</th>
                                        <th>Pattern (Hex)</th>
                                        <th></th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {signatures.map(sig => (
                                        <tr key={sig.name}>
                                            <td>{sig.name}</td>
                                            <td><span className={severityBadgeClass(sig.severity)}>{sig.severity}</span></td>
                                            <td>{sig.description}</td>
                                            <td className="mono">{sig.pattern_hex}</td>
                                            <td>
                                                <button
                                                    className="btn btn-danger btn-xs"
                                                    onClick={() => handleRemoveSignature(sig.name)}
                                                >
                                                    Remove
                                                </button>
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </section>
            )}

            {alerts.length > 0 && (
                <section className="alerts-panel">
                    <div className="filter-bar" style={{marginBottom: '0.5rem'}}>
                        <span className="stat-label" style={{margin: 0}}>Live Security Alerts ({alerts.length})</span>
                        <button className="btn btn-secondary btn-xs" onClick={() => setAlerts([])}>Clear Alerts</button>
                    </div>
                    {alerts.map(alert => (
                        <div key={alert.id ?? alert.signature_name} className="alert-item">
                            <div className="alert-row">
                                <span className="alert-name">
                                    {alert.signature_name}
                                    {alert.src_ip ? ` (${alert.src_ip} -> ${alert.dst_ip || '?'})` : ''}
                                </span>
                                <span className={severityBadgeClass(alert.severity)}>{alert.severity}</span>
                            </div>
                            <p className="alert-desc">{alert.description}</p>
                        </div>
                    ))}
                </section>
            )}

            {isSniffing ? (
                <section className="card">
                    <div className="card-header">
                        <div>
                            <h3 className="card-title">Live Traffic Monitor — {selectedIface}</h3>
                            <p className="card-subtitle">Showing {filteredLivePackets.length} of {livePackets.length} recent packets</p>
                        </div>
                        <input
                            className="control-input filter-input"
                            placeholder="Filter IP, port, protocol, flags..."
                            value={searchQuery}
                            onChange={e => setSearchQuery(e.target.value)}
                        />
                    </div>
                    <div className="table-wrap">
                        <table className="data-table">
                            <thead>
                                <tr>
                                    <th>Source</th>
                                    <th>Destination</th>
                                    <th>Protocol</th>
                                    <th>Flags</th>
                                    <th>Size</th>
                                    <th>Status</th>
                                </tr>
                            </thead>
                            <tbody>
                                {filteredLivePackets.map(pkt => (
                                    <tr key={pkt.id} className={pkt.threats && pkt.threats.length > 0 ? 'row-threat' : ''}>
                                        <td className="mono">{formatEndpoint(pkt.src_ip, pkt.src_port)}</td>
                                        <td className="mono">{formatEndpoint(pkt.dst_ip, pkt.dst_port)}</td>
                                        <td><span className="badge badge-proto">{pkt.protocol}</span></td>
                                        <td className="mono">{pkt.flags || '-'}</td>
                                        <td>{pkt.raw_length} B</td>
                                        <td>
                                            {pkt.threats && pkt.threats.length > 0 ? (
                                                <span className="badge badge-critical">
                                                    {pkt.threats.length} THREAT{pkt.threats.length > 1 ? 'S' : ''}
                                                </span>
                                            ) : (
                                                <span className="badge badge-clean">CLEAN</span>
                                            )}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </section>
            ) : report ? (
                <div>
                    <div className="stats-grid">
                        <div className="stat-card">
                            <p className="stat-label">Packets</p>
                            <p className="stat-value">{report.packet_count.toLocaleString()}</p>
                        </div>
                        <div className="stat-card">
                            <p className="stat-label">Duration</p>
                            <p className="stat-value">{report.duration_seconds.toFixed(2)}s</p>
                        </div>
                        <div className="stat-card">
                            <p className="stat-label">Sections</p>
                            <p className="stat-value">{report.sections.length}</p>
                        </div>
                        <div className="stat-card">
                            <p className="stat-label">Generated</p>
                            <p className="stat-value" style={{fontSize: '1.25rem', marginTop: '0.35rem'}}>
                                {new Date(report.generated_at).toLocaleTimeString()}
                            </p>
                        </div>
                    </div>

                    <div className="filter-bar">
                        <input
                            className="control-input filter-input"
                            placeholder="Filter rows across all report sections..."
                            value={searchQuery}
                            onChange={e => setSearchQuery(e.target.value)}
                        />
                        <div className="toolbar">
                            <select
                                className="control-select"
                                value={exportFormat}
                                onChange={e => setExportFormat(e.target.value)}
                            >
                                <option value="html">HTML</option>
                                <option value="json">JSON</option>
                                <option value="sarif">SARIF</option>
                                <option value="csv">CSV</option>
                                <option value="yaml">YAML</option>
                                <option value="table">Markdown</option>
                            </select>
                            <button className="btn btn-secondary" onClick={handleExport} disabled={!currentPcapPath}>
                                Export Report
                            </button>
                        </div>
                    </div>

                    {report.sections.map(section => {
                        const rows = section.data || [];
                        const filteredRows = queryLower
                            ? rows.filter(row =>
                                  Object.values(row).some(v => formatCellValue(v).toLowerCase().includes(queryLower))
                              )
                            : rows;

                        // Union of all column keys across rows so heterogeneous rows never drop columns
                        const colSet = new Set<string>();
                        for (const row of filteredRows) {
                            Object.keys(row).forEach(k => colSet.add(k));
                        }
                        const cols = Array.from(colSet);

                        return (
                            <section key={section.title} className="card">
                                <div className="card-header">
                                    <div>
                                        <h3 className="card-title">{section.title}</h3>
                                        {section.summary && <p className="card-subtitle">{section.summary}</p>}
                                    </div>
                                    <span className="badge badge-info">
                                        {queryLower ? `${filteredRows.length} / ${section.count}` : `${section.count} items`}
                                    </span>
                                </div>
                                {filteredRows.length > 0 && (
                                    <div className="table-wrap">
                                        <table className="data-table">
                                            <thead>
                                                <tr>
                                                    {cols.map(col => (
                                                        <th key={col}>{col}</th>
                                                    ))}
                                                </tr>
                                            </thead>
                                            <tbody>
                                                {filteredRows.map((row, rIdx) => (
                                                    <tr key={`${section.title}-${rIdx}`}>
                                                        {cols.map(col => {
                                                            const text = formatCellValue(row[col]);
                                                            return (
                                                                <td key={col} title={text}>
                                                                    {col === 'severity' && text ? (
                                                                        <span className={severityBadgeClass(text)}>{text}</span>
                                                                    ) : (
                                                                        text
                                                                    )}
                                                                </td>
                                                            );
                                                        })}
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    </div>
                                )}
                            </section>
                        );
                    })}
                </div>
            ) : (
                <div className="dropzone" onClick={handleOpenPCAP} role="button" tabIndex={0}>
                    <div className="dropzone-icon">🔍</div>
                    <h2 className="dropzone-title">No Capture Loaded</h2>
                    <p className="dropzone-text">
                        Drag and drop a .pcap or .pcapng file here, click to browse, or select an interface and start Live Sniff.
                    </p>
                </div>
            )}
        </div>
    );
}

export default App;
