import { useEffect, useMemo, useRef, useState } from 'react'
import {
  Activity, AlertOctagon, AlertTriangle, ArrowDownToLine, ArrowUpRight,
  CheckCircle2, ChevronRight, CircleHelp, Clock3, Database, FileSearch,
  FileText, Fingerprint, Gauge, Globe2, HardDriveUpload, Layers3,
  LoaderCircle, Network, Plus, Radar, RefreshCw, Search, Shield, ShieldAlert,
  Server, Wifi, ShieldCheck, UploadCloud, X, Zap, Eye, Pencil, Trash2,
} from 'lucide-react'

const API = import.meta.env.VITE_API_BASE_URL || 'https://nids-1-1.onrender.com'
const fmt = (n) => Number(n || 0).toLocaleString()
const pct = (n) => `${(Number(n || 0) * 100).toFixed(1)}%`
const showValue = (value) => value === null || value === undefined || value === '' ? 'N/A' : value

function isValidIpAddress(value) {
  const ip = value.trim()
  if (ip.includes(':')) {
    try { return new URL(`http://[${ip}]`).hostname.startsWith('[') } catch { return false }
  }
  const parts = ip.split('.')
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

function Metric({ icon: Icon, label, value, detail, tone = 'blue' }) {
  return <div className="metric-card">
    <div className={`metric-icon ${tone}`}><Icon size={18} /></div>
    <div className="metric-label">{label}</div>
    <div className="metric-value">{value}</div>
    <div className="metric-detail">{detail}</div>
  </div>
}

function Severity({ value }) {
  const key = (value || 'LOW').toLowerCase()
  return <span className={`severity ${key}`}>{value || 'LOW'}</span>
}

function ModeBanner({ report }) {
  if (report.analysis_mode === 'ml_model') return <div className="mode-banner success"><ShieldCheck size={18}/><div><strong>ML inference completed</strong><span>{report.label_description}. Confidence is the model's maximum class probability, not a guarantee.</span></div></div>
  if (report.analysis_mode === 'benchmark_labels') return <div className="mode-banner warning"><CircleHelp size={18}/><div><strong>Benchmark labels are being displayed</strong><span>{report.label_description}. {report.model?.ready ? `The model was loaded but not applied: ${report.model.message || 'input schema mismatch'}` : 'The extracted model artifacts are not available to the backend.'}</span></div></div>
  return <div className="mode-banner warning"><AlertTriangle size={18}/><div><strong>No ML prediction available</strong><span>{report.label_description}. No attack class is invented when neither a model nor dataset labels are available.</span></div></div>
}

function App() {
  const [file, setFile] = useState(null)
  const [report, setReport] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [health, setHealth] = useState(null)
  const [dragging, setDragging] = useState(false)
  const [activeTab, setActiveTab] = useState('overview')
  const [query, setQuery] = useState('')
  const [deviceData, setDeviceData] = useState({ devices: [], summary: {} })
  const [deviceForm, setDeviceForm] = useState({})
  const [deviceModal, setDeviceModal] = useState(null)
  const [deviceProvision, setDeviceProvision] = useState(null)
  const [deviceDetails, setDeviceDetails] = useState(null)
  const [deviceError, setDeviceError] = useState('')
  const [deviceBusy, setDeviceBusy] = useState(false)
  const [deviceQuery, setDeviceQuery] = useState('')
  const [deviceStatusFilter, setDeviceStatusFilter] = useState('all')
  const fileRef = useRef(null)

  async function loadHealth() {
    try {
      const response = await fetch(`${API}/api/health`)
      if (!response.ok) throw new Error('API unavailable')
      setHealth(await response.json())
    } catch (err) {
      console.error('Health check failed:', err)
      setHealth({ status: 'offline', ml_model: { ready: false, message: 'Backend not reachable' } })
    }
  }
  useEffect(() => { loadHealth() }, [])

  async function loadDevices() {
    try {
      const response = await fetch(`${API}/api/devices`)
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Could not load devices')
      setDeviceData(payload)
      setDeviceError('')
    } catch (err) { setDeviceError(err.message) }
  }
  useEffect(() => {
    if (activeTab !== 'sensors') return
    loadDevices()
    // Strip trailing slash before substituting the protocol so we never produce
    // a double-slash in the WebSocket path (e.g. "ws://host//api/ws").
    const wsBase = API.replace(/\/+$/, '')
    const socket = new WebSocket(wsBase.replace(/^http/, 'ws') + '/api/ws')
    socket.onmessage = () => loadDevices()
    const refresh = setInterval(loadDevices, 10000)
    return () => { clearInterval(refresh); socket.close() }
  }, [activeTab])

  function openDeviceModal(mode, device = null) {
    setDeviceError('')
    if (mode === 'add') setDeviceProvision(null)
    setDeviceModal({ mode, device })
    setDeviceForm(mode === 'edit' ? {
      device_name: device.device_name || '',
      ip_address: device.ip_address || '',
      hostname: device.hostname || '',
      operating_system: device.operating_system || 'Other',
      description: device.description || '',
      admin_key: '',
    } : { device_name: '', ip_address: '', hostname: '', operating_system: 'Windows', description: '', admin_key: '' })
  }

  async function saveDevice(event) {
    event.preventDefault()
    setDeviceError('')
    const mode = deviceModal?.mode
    const device = deviceModal?.device
    if (!deviceForm.admin_key) return setDeviceError('Enter the backend admin key to authorize this change.')
    if (mode !== 'remove' && !isValidIpAddress(deviceForm.ip_address || '')) {
      return setDeviceError('Enter a valid IPv4 or IPv6 address.')
    }
    setDeviceBusy(true)
    try {
      const headers = { 'X-Admin-Key': deviceForm.admin_key }
      if (mode === 'remove') {
        const response = await fetch(`${API}/api/devices/${device.device_id}`, { method: 'DELETE', headers })
        if (!response.ok) {
          const payload = await response.json()
          throw new Error(payload.detail || 'Device removal failed')
        }
        setDeviceModal(null)
      } else {
        headers['Content-Type'] = 'application/json'
        const payload = {
          device_name: deviceForm.device_name.trim(),
          ip_address: deviceForm.ip_address.trim(),
          hostname: deviceForm.hostname.trim() || null,
          operating_system: deviceForm.operating_system,
          description: deviceForm.description.trim() || null,
        }
        const url = mode === 'edit' ? `${API}/api/devices/${device.device_id}` : `${API}/api/devices`
        const response = await fetch(url, {
          method: mode === 'edit' ? 'PATCH' : 'POST',
          headers,
          body: JSON.stringify(payload),
        })
        const result = await response.json()
        if (!response.ok) throw new Error(result.detail || 'Device update failed')
        if (mode === 'add') {
          setDeviceProvision({ device: result.device.device, api_key: result.api_key })
        }
        setDeviceModal(null)
      }
      setDeviceForm({})
      await loadDevices()
    } catch (err) { setDeviceError(err.message) } finally { setDeviceBusy(false) }
  }

  async function openDeviceDetails(device) {
    setDeviceDetails({ loading: true, device })
    try {
      const response = await fetch(`${API}/api/devices/${device.device_id}`)
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Could not load device details')
      setDeviceDetails(payload)
    } catch (err) { setDeviceDetails({ error: err.message, device }) }
  }

  function acceptFile(candidate) {
    setError('')
    setReport(null)
    if (!candidate) return
    if (!candidate.name.toLowerCase().endsWith('.csv')) return setError('This MVP currently accepts CSV files only.')
    if (candidate.size > 100 * 1024 * 1024) return setError('File is larger than the 100 MB MVP limit.')
    setFile(candidate)
  }

  async function analyze() {
    if (!file) return
    setBusy(true); setError(''); setReport(null)
    const body = new FormData()
    body.append('file', file)
    try {
      const response = await fetch(`${API}/api/analyze`, { method: 'POST', body })
      const payload = await response.json()
      if (!response.ok) throw new Error(payload.detail || 'Analysis failed')
      setReport(payload)
      setActiveTab('overview')
    } catch (err) { setError(err.message || 'Could not connect to the analysis API.') }
    finally { setBusy(false); loadHealth() }
  }

  const filteredIPs = useMemo(() => {
    const rows = report?.top_source_ips || []
    if (!query.trim()) return rows
    return rows.filter(x => `${x.source_ip} ${x.attack_type} ${x.severity}`.toLowerCase().includes(query.toLowerCase()))
  }, [report, query])
  const filteredDevices = useMemo(() => {
    const needle = deviceQuery.trim().toLowerCase()
    return (deviceData.devices || []).filter(device => {
      const matchesQuery = !needle || `${device.device_name} ${device.hostname || ''} ${device.ip_address || ''}`.toLowerCase().includes(needle)
      const matchesStatus = deviceStatusFilter === 'all' || device.status === deviceStatusFilter
      return matchesQuery && matchesStatus
    })
  }, [deviceData, deviceQuery, deviceStatusFilter])

  function downloadJson() {
    if (!report) return
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${report.report_id}.json`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    // Defer revocation so the browser has time to initiate the download.
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  function downloadAlertsCsv() {
    if (!report) return
    const rows = report.alerts || []
    const headers = ['source_ip','attack_type','flows','risk_score','severity','destination_ports','ml_confidence']
    const quote = (v) => `"${String(v ?? '').replaceAll('"','""')}"`
    const csv = [headers.join(','), ...rows.map(r => headers.map(h => quote(r[h])).join(','))].join('\n')
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url
    a.download = `${report.report_id}-source-ip-alerts.csv`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  const summary = report?.summary
  const maxAttack = Math.max(1, ...(report?.attack_distribution || []).map(x => x.flows))

  return <div className="app-shell">
    <aside className="sidebar">
      <div className="brand"><div className="brand-mark"><Radar size={22}/></div><div><b>NIDS<span>LAB</span></b><small>LOG ANALYZER</small></div></div>
      <div className="workspace-label">WORKSPACE</div>
      <button className={`nav-item ${activeTab === 'overview' ? 'active' : ''}`} onClick={() => setActiveTab('overview')}><Gauge size={17}/> Overview</button>
      <button className={`nav-item ${activeTab === 'sources' ? 'active' : ''}`} onClick={() => setActiveTab('sources')}><Fingerprint size={17}/> Source IPs</button>
      <button className={`nav-item ${activeTab === 'alerts' ? 'active' : ''}`} onClick={() => setActiveTab('alerts')}><ShieldAlert size={17}/> Findings <span className="nav-count">{report?.alerts?.length || 0}</span></button>
      <button className={`nav-item ${activeTab === 'sensors' ? 'active' : ''}`} onClick={() => setActiveTab('sensors')}><Server size={17}/> Connected Devices</button>
      <div className="sidebar-bottom">
        <div className="system-card"><div className="system-head"><span className={`status-dot ${health?.status === 'ok' ? 'online' : ''}`}></span> API STATUS</div><strong>{health?.status === 'ok' ? 'Connected' : 'Disconnected'}</strong><small>{health?.ml_model?.ready ? 'ML model loaded' : 'ML model unavailable'}</small></div>
        <div className="sidebar-foot"><Shield size={14}/> Defensive analysis workspace</div>
      </div>
    </aside>

    <main className="main-content">
      <header className="topbar"><div className="breadcrumb">Security Operations <ChevronRight size={14}/> <b>{activeTab === 'sensors' ? 'Connected Devices' : 'Log Analysis'}</b></div><div className="topbar-right"><span className="env-pill"><span className="status-dot online"></span> LOCAL LAB</span><button className="icon-button" title="Refresh API status" onClick={loadHealth}><RefreshCw size={16}/></button></div></header>
      <div className="page-wrap">
        {activeTab !== 'sensors' && <section className="page-heading"><div><div className="eyebrow"><span className="eyebrow-line"></span> NETWORK THREAT INTELLIGENCE</div><h1>NIDS Log Analyzer</h1><p>Upload CICIDS2017 flow records and generate an explainable intrusion investigation report.</p></div><div className="heading-tag"><Activity size={15}/> MVP · PHASE 01</div></section>}

        {activeTab === 'sensors' ? <section className="device-workspace">
          <div className="page-heading device-heading"><div><div className="eyebrow"><span className="eyebrow-line"></span> DEVICE TELEMETRY</div><h1>Connected Devices</h1><p>Register and monitor network devices connected to your NIDS infrastructure.</p></div><button className="button-primary" onClick={() => openDeviceModal('add')}><Plus size={15}/> Add Device</button></div>
          <div className="metrics-grid">
            <Metric icon={Server} label="TOTAL DEVICES" value={fmt(deviceData.summary.total_devices)} detail="Registered network devices" tone="blue"/>
            <Metric icon={Wifi} label="ONLINE DEVICES" value={fmt(deviceData.summary.online_devices)} detail="Heartbeat within 90 seconds" tone="green"/>
            <Metric icon={AlertTriangle} label="OFFLINE DEVICES" value={fmt(deviceData.summary.offline_devices)} detail="Offline or awaiting first heartbeat" tone="orange"/>
          </div>
          {deviceError && !deviceModal && <div className="error-banner"><AlertOctagon size={16}/>{deviceError}</div>}
          {deviceProvision && <section className="device-provision card">
            <div className="card-heading"><div><h3>Device added successfully</h3><p>{deviceProvision.device.device_name} · {deviceProvision.device.ip_address} · Sensor {deviceProvision.device.sensor_id}</p></div><button className="icon-button" title="Dismiss provisioning details" onClick={() => setDeviceProvision(null)}><X size={15}/></button></div>
            <p className="provision-warning">The sensor is registered but packet capture has not started. Install and run the Windows sensor on this device.</p>
            <div className="provision-grid"><div><b>Backend API URL</b><code>{API}</code></div><div><b>One-time sensor key</b><code>{deviceProvision.api_key}</code><button className="button-ghost" onClick={() => navigator.clipboard.writeText(deviceProvision.api_key)}>Copy sensor key</button></div></div>
            <ol className="provision-steps"><li>Install Python, Npcap, and the dependencies in <code>NIDS-Windows-Sensor/requirements.txt</code> on the device.</li><li>Set the API URL and sensor key in <code>NIDS-Windows-Sensor/config.json</code>; do not share the admin key with the sensor.</li><li>Run <code>run_sensor.bat</code> as administrator and choose the capture interface. The device becomes online after its first heartbeat.</li></ol>
          </section>}
          <section className="card table-card device-table-card">
            <div className="card-heading"><div><h3>Registered devices</h3><p>Sensor status, flow totals, and detections reported by each device</p></div>
              <div className="table-tools"><label className="search-box"><Search size={14}/><input placeholder="Search name, hostname, IP" value={deviceQuery} onChange={e => setDeviceQuery(e.target.value)}/></label>
                <select className="device-filter" value={deviceStatusFilter} onChange={e => setDeviceStatusFilter(e.target.value)} aria-label="Filter devices by sensor status"><option value="all">All statuses</option><option value="online">Online</option><option value="offline">Offline</option><option value="pending">Pending</option></select>
                <button className="icon-button" title="Refresh device list" onClick={loadDevices}><RefreshCw size={15}/></button></div>
            </div>
            <div className="table-scroll"><table><thead><tr><th>DEVICE NAME</th><th>IP ADDRESS</th><th>HOSTNAME</th><th>OS</th><th>SENSOR ID</th><th>STATUS</th><th>LAST SEEN</th><th>FLOWS</th><th>THREATS</th><th>ACTIONS</th></tr></thead><tbody>
              {filteredDevices.map(device => <tr key={device.device_id}>
                <td>{device.device_name}</td><td><code>{showValue(device.ip_address)}</code></td><td>{showValue(device.hostname)}</td><td>{showValue(device.operating_system)}</td>
                <td><code>{device.sensor_id}</code></td><td><span className={`severity ${device.status === 'online' ? 'low' : device.status === 'pending' ? 'medium' : 'high'}`}>{device.status}</span></td>
                <td>{device.last_seen ? new Date(device.last_seen).toLocaleString() : 'N/A'}</td><td>{fmt(device.flows_detected)}</td><td>{fmt(device.threats)}</td>
                <td><div className="device-actions"><button className="text-button" onClick={() => openDeviceDetails(device)}><Eye size={14}/> Details</button><button className="text-button" onClick={() => openDeviceModal('edit', device)} title="Edit device"><Pencil size={14}/></button><button className="text-button danger" onClick={() => openDeviceModal('remove', device)} title="Remove device"><Trash2 size={14}/></button></div></td>
              </tr>)}
              {!filteredDevices.length && <tr><td colSpan="10" className="table-empty">{deviceData.devices?.length ? 'No devices match this search or status.' : 'No devices registered yet. Add a device to provision its sensor.'}</td></tr>}
            </tbody></table></div>
          </section>
          <div className="disclaimer"><CircleHelp size={16}/><div><b>Sensor installation note</b><ul><li>Adding a device provisions an identity only; it does not start packet capture.</li><li>Install the sensor on a device or network interface you own or are authorized to monitor.</li><li>Flow predictions use the existing CICIDS-compatible 70-feature model and are not calibrated compromise probabilities.</li><li>Use HTTPS and configure a strong NIDS_ADMIN_API_KEY before exposing the API outside localhost.</li></ul></div></div>
        </section> : <>
        <section className="upload-panel">
          <div className="section-title"><div className="section-icon"><HardDriveUpload size={18}/></div><div><h2>Analyze a log file</h2><p>CSV ingestion · CICIDS2017 feature schema</p></div></div>
          <div className={`dropzone ${dragging ? 'dragging' : ''} ${file ? 'has-file' : ''}`} onDragOver={e => {e.preventDefault();setDragging(true)}} onDragLeave={() => setDragging(false)} onDrop={e => {e.preventDefault();setDragging(false);acceptFile(e.dataTransfer.files?.[0])}} onClick={() => fileRef.current?.click()} role="button" tabIndex={0} onKeyDown={e => e.key === 'Enter' && fileRef.current?.click()}>
            <input ref={fileRef} type="file" accept=".csv,text/csv" hidden onChange={e => acceptFile(e.target.files?.[0])}/>
            <div className="upload-symbol"><UploadCloud size={24}/></div>
            {file ? <><strong>{file.name}</strong><span>{(file.size / 1024 / 1024).toFixed(2)} MB · Ready to analyze</span></> : <><strong>Drop your CICIDS2017 CSV here</strong><span>or <em>browse files</em> from your computer</span><small>CSV only · Maximum 100 MB and 300,000 rows per upload</small></>}
          </div>
          <div className="upload-actions"><div className="upload-note"><FileText size={15}/> {file ? 'File selected. Analysis runs locally through your backend.' : 'Start with one CICIDS2017 daily CSV file.'}</div><div className="action-buttons">{file && <button className="button-ghost" onClick={() => {setFile(null);setReport(null);setError('')}}><X size={15}/> Clear</button>}<button className="button-primary" disabled={!file || busy} onClick={analyze}>{busy ? <><LoaderCircle className="spin" size={16}/> Analyzing…</> : <><Zap size={16}/> Analyze file</>}</button></div></div>
          {error && <div className="error-banner"><AlertOctagon size={17}/>{error}</div>}
        </section>

        {!report && <section className="empty-state"><div className="empty-graphic"><Network size={34}/><div className="orbit orbit-one"></div><div className="orbit orbit-two"></div></div><h2>Waiting for network telemetry</h2><p>Upload a CICIDS2017 CSV to inspect attack labels, source IPs, traffic patterns and risk indicators.</p><div className="empty-features"><span><CheckCircle2 size={14}/> Flow-level analysis</span><span><CheckCircle2 size={14}/> Source IP grouping</span><span><CheckCircle2 size={14}/> ML-ready pipeline</span></div></section>}

        {report && <>
          <div className="report-toolbar"><div><div className="report-id">REPORT / {report.report_id}</div><div className="report-subtitle"><Clock3 size={13}/> {new Date(report.created_at).toLocaleString()} <span className="separator">·</span> {report.filename}</div></div><div className="action-buttons"><button className="button-ghost" onClick={downloadAlertsCsv}><ArrowDownToLine size={15}/> Alerts CSV</button><button className="button-ghost" onClick={downloadJson}><ArrowDownToLine size={15}/> Full JSON</button></div></div>
          <ModeBanner report={report}/>

          <div className="metrics-grid">
            <Metric icon={Layers3} label="FLOWS ANALYZED" value={fmt(summary.total_flows)} detail="Rows processed from file" tone="blue"/>
            <Metric icon={ShieldCheck} label="BENIGN FLOWS" value={fmt(summary.benign_flows)} detail={`${summary.total_flows ? (summary.benign_flows/summary.total_flows*100).toFixed(1) : 0}% of records`} tone="green"/>
            <Metric icon={AlertTriangle} label="SUSPICIOUS FLOWS" value={fmt(summary.suspicious_flows)} detail="Non-benign classifications" tone="orange"/>
            <Metric icon={Globe2} label="FLAGGED SOURCE IPs" value={fmt(summary.flagged_source_ips)} detail="Grouped by observed source IP" tone="purple"/>
          </div>

          <div className="content-grid">
            <section className="card attack-card"><div className="card-heading"><div><h3>Attack classification</h3><p>Distribution across analyzed flow records</p></div><span className="subtle-tag">{report.attack_distribution.length} classes</span></div>
              {report.attack_distribution.length ? <div className="bars">{report.attack_distribution.slice(0,9).map(item => <div className="bar-row" key={item.attack_type}><div className="bar-meta"><span>{item.attack_type}</span><b>{fmt(item.flows)}</b></div><div className="bar-track"><div className="bar-fill" style={{width:`${Math.max(2,item.flows/maxAttack*100)}%`}}></div></div></div>)}</div> : <div className="no-data">No attack classes available in this report.</div>}
            </section>
            <section className="card posture-card"><div className="card-heading"><div><h3>Detection posture</h3><p>Current report summary</p></div><div className="posture-icon"><ShieldAlert size={18}/></div></div>
              <div className="posture-stats"><div><span className="posture-number critical-text">{summary.critical_alerts}</span><span>Critical</span></div><div><span className="posture-number high-text">{summary.high_alerts}</span><span>High</span></div><div><span className="posture-number">{fmt(summary.flagged_source_ips)}</span><span>Source IPs</span></div></div>
              <div className="posture-foot"><Database size={14}/> {report.model?.ready && report.model?.applied ? 'Notebook model applied' : 'Benchmark / non-ML analysis'} </div>
            </section>
          </div>

          <section className="card table-card"><div className="card-heading"><div><h3>{activeTab === 'alerts' ? 'Security findings' : 'Priority source IPs'}</h3><p>Highest risk-score source groups from this upload</p></div><div className="table-tools"><div className="search-box"><FileSearch size={14}/><input placeholder="Search IP or attack" value={query} onChange={e => setQuery(e.target.value)}/></div><button className="text-button" onClick={() => setActiveTab(activeTab === 'alerts' ? 'sources' : 'alerts')}>{activeTab === 'alerts' ? 'Source IP view' : 'View all findings'} <ArrowUpRight size={14}/></button></div></div>
            <div className="table-scroll"><table><thead><tr><th>SOURCE IP</th><th>CLASSIFICATION</th><th>FLOWS</th><th>RISK INDEX</th><th>SEVERITY</th><th>ML CONFIDENCE</th></tr></thead><tbody>
              {filteredIPs.slice(0,12).map((ip,i) => <tr key={`${ip.source_ip}-${i}`}><td><span className="ip-cell"><span className="ip-dot"></span>{ip.source_ip}</span></td><td><span className="attack-pill">{ip.attack_type}</span></td><td>{fmt(ip.flows)}</td><td><div className="risk-cell"><span>{ip.risk_score}</span><div className="risk-track"><i style={{width:`${ip.risk_score}%`}}/></div></div></td><td><Severity value={ip.severity}/></td><td>{ip.ml_confidence == null ? <span className="muted">—</span> : pct(ip.ml_confidence)}</td></tr>)}
              {!filteredIPs.length && <tr><td colSpan="6" className="table-empty">No source-IP findings match this search.</td></tr>}
            </tbody></table></div><div className="table-footer">Showing {Math.min(12,filteredIPs.length)} of {filteredIPs.length} source groups <span>Source IPs are observed addresses, not verified attacker identities.</span></div>
          </section>

          <section className="card findings-card"><div className="card-heading"><div><h3>Investigation evidence</h3><p>Explainable signals behind the top source-IP findings</p></div><span className="subtle-tag">Top 5</span></div>
            <div className="finding-list">{(report.alerts || []).slice(0,5).map(alert => <div className="finding" key={alert.alert_id}><div className="finding-symbol"><AlertTriangle size={17}/></div><div className="finding-body"><div className="finding-title"><b>{alert.source_ip}</b><Severity value={alert.severity}/><span className="attack-pill">{alert.attack_type}</span></div><ul>{alert.evidence.map((ev,i)=><li key={i}>{ev}</li>)}</ul></div><div className="risk-score"><strong>{alert.risk_score}</strong><small>RISK</small></div></div>)}{!report.alerts?.length && <div className="no-data">No source-IP findings were produced. Check whether the file contains source IP and label columns.</div>}</div>
          </section>

          <section className="disclaimer"><CircleHelp size={16}/><div><b>Interpretation notes</b><ul>{report.limitations.map((x,i)=><li key={i}>{x}</li>)}</ul></div></section>
        </>}
        </>}
        {deviceModal && <div className="device-modal-backdrop" onMouseDown={event => event.target === event.currentTarget && setDeviceModal(null)}>
          <section className="device-modal card" role="dialog" aria-modal="true" aria-labelledby="device-modal-title">
            <div className="card-heading"><div><h3 id="device-modal-title">{deviceModal.mode === 'add' ? 'Add Device' : deviceModal.mode === 'edit' ? 'Edit Device' : 'Remove Device'}</h3><p>{deviceModal.mode === 'remove' ? `Remove ${deviceModal.device.device_name} and revoke its sensor key? Historical events will be retained.` : 'Admin authorization is sent only to the backend for this request.'}</p></div><button type="button" className="icon-button" title="Close" onClick={() => setDeviceModal(null)}><X size={15}/></button></div>
            <form className="device-form" onSubmit={saveDevice}>
              {deviceModal.mode !== 'remove' && <>
                <label>Device Name<input required maxLength="120" value={deviceForm.device_name || ''} onChange={event => setDeviceForm({ ...deviceForm, device_name: event.target.value })} placeholder="Windows Laptop"/></label>
                <label>IP Address<input required maxLength="45" value={deviceForm.ip_address || ''} onChange={event => setDeviceForm({ ...deviceForm, ip_address: event.target.value })} placeholder="192.168.1.20"/></label>
                <label>Hostname (optional)<input maxLength="255" value={deviceForm.hostname || ''} onChange={event => setDeviceForm({ ...deviceForm, hostname: event.target.value })} placeholder="LAPTOP-ABC"/></label>
                <label>Operating System<select value={deviceForm.operating_system || 'Windows'} onChange={event => setDeviceForm({ ...deviceForm, operating_system: event.target.value })}><option>Windows</option><option>Linux</option><option>macOS</option><option>Other</option></select></label>
                <label className="device-description">Description (optional)<textarea maxLength="500" rows="3" value={deviceForm.description || ''} onChange={event => setDeviceForm({ ...deviceForm, description: event.target.value })} placeholder="Authorized device description"/></label>
              </>}
              <label className="device-admin-key">Backend Admin Key<input required type="password" autoComplete="new-password" value={deviceForm.admin_key || ''} onChange={event => setDeviceForm({ ...deviceForm, admin_key: event.target.value })} placeholder="Entered for this request only"/></label>
              {deviceError && <div className="error-banner"><AlertOctagon size={16}/>{deviceError}</div>}
              <div className="device-modal-actions"><button type="button" className="button-ghost" onClick={() => setDeviceModal(null)}>Cancel</button><button type="submit" className={deviceModal.mode === 'remove' ? 'button-danger' : 'button-primary'} disabled={deviceBusy}>{deviceBusy ? 'Saving…' : deviceModal.mode === 'add' ? 'Register Device' : deviceModal.mode === 'edit' ? 'Save Changes' : 'Remove Device'}</button></div>
            </form>
          </section>
        </div>}
        {deviceDetails && <div className="device-modal-backdrop" onMouseDown={event => event.target === event.currentTarget && setDeviceDetails(null)}>
          <section className="device-detail-modal card" role="dialog" aria-modal="true" aria-labelledby="device-details-title">
            <div className="card-heading"><div><h3 id="device-details-title">Device Details</h3><p>{deviceDetails.device?.device_name || ''}</p></div><button className="icon-button" title="Close details" onClick={() => setDeviceDetails(null)}><X size={15}/></button></div>
            {deviceDetails.loading ? <div className="no-data">Loading device information…</div> : deviceDetails.error ? <div className="error-banner"><AlertOctagon size={16}/>{deviceDetails.error}</div> : <>
              <div className="device-info-grid">
                <div><small>DEVICE NAME</small><b>{showValue(deviceDetails.device.device_name)}</b></div><div><small>IP ADDRESS</small><b>{showValue(deviceDetails.device.ip_address)}</b></div>
                <div><small>HOSTNAME</small><b>{showValue(deviceDetails.device.hostname)}</b></div><div><small>OPERATING SYSTEM</small><b>{showValue(deviceDetails.device.operating_system)}</b></div>
                <div><small>SENSOR ID</small><b>{deviceDetails.device.sensor_id}</b></div><div><small>SENSOR STATUS</small><b>{deviceDetails.device.status}</b></div>
                <div><small>LAST HEARTBEAT</small><b>{deviceDetails.device.last_seen ? new Date(deviceDetails.device.last_seen).toLocaleString() : 'N/A'}</b></div>
                <div><small>LOCAL IP ADDRESSES</small><b>{deviceDetails.device.local_ips?.length ? deviceDetails.device.local_ips.join(', ') : 'N/A'}</b></div>
                <div className="device-info-wide"><small>NETWORK INTERFACES</small><b>{deviceDetails.device.interfaces?.length ? deviceDetails.device.interfaces.map(iface => `${iface.name || 'N/A'}${iface.ipv4 ? ` (${iface.ipv4})` : ''}`).join(', ') : 'N/A'}</b></div>
                <div className="device-info-wide"><small>DESCRIPTION</small><b>{showValue(deviceDetails.device.description)}</b></div>
              </div>
              <section className="detail-section"><div className="card-heading"><div><h3>Network Information</h3></div></div><div className="detail-metrics">
                <div><small>TOTAL FLOWS</small><b>{showValue(deviceDetails.network.total_flows)}</b></div><div><small>INCOMING</small><b>{showValue(deviceDetails.network.incoming_flows)}</b></div>
                <div><small>OUTGOING</small><b>{showValue(deviceDetails.network.outgoing_flows)}</b></div><div><small>TCP</small><b>{showValue(deviceDetails.network.tcp_flows)}</b></div>
                <div><small>UDP</small><b>{showValue(deviceDetails.network.udp_flows)}</b></div><div><small>UNIQUE REMOTE IPs</small><b>{showValue(deviceDetails.network.unique_remote_ips)}</b></div>
              </div></section>
              <section className="detail-section"><div className="card-heading"><div><h3>Security Information</h3></div><span className="severity high">{deviceDetails.security.total_threats} threats</span></div><div className="detail-metrics security-counts">
                {Object.entries(deviceDetails.security.prediction_counts).map(([label, count]) => <div key={label}><small>{label.toUpperCase()}</small><b>{showValue(count)}</b></div>)}
              </div></section>
              <section className="detail-section"><div className="card-heading"><div><h3>Recent Activity</h3><p>Latest flow records reported for this device</p></div></div><div className="table-scroll"><table><thead><tr><th>TIMESTAMP</th><th>SOURCE</th><th>DESTINATION</th><th>PROTOCOL</th><th>PREDICTION</th><th>CONFIDENCE</th></tr></thead><tbody>
                {deviceDetails.recent_activity.map((flow, index) => <tr key={`${flow.timestamp}-${index}`}><td>{showValue(flow.timestamp)}</td><td>{showValue(flow.source_ip)}:{showValue(flow.source_port)}</td><td>{showValue(flow.destination_ip)}:{showValue(flow.destination_port)}</td><td>{showValue(flow.protocol)}</td><td><span className="attack-pill">{showValue(flow.prediction)}</span></td><td>{flow.confidence == null ? 'N/A' : pct(flow.confidence)}</td></tr>)}
                {!deviceDetails.recent_activity.length && <tr><td colSpan="6" className="table-empty">No flow records received for this device.</td></tr>}
              </tbody></table></div></section>
            </>}
          </section>
        </div>}
        <footer className="footer"><span> NIDS LAB <i>·</i> Defensive research prototype</span><span>CSV + sensor inference · Detection only, no automatic blocking</span></footer>
      </div>
    </main>
  </div>
}

export default App
