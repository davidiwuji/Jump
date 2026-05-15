import React, { useState, useEffect, useRef } from 'react';
import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';

const API_BASE = "http://127.0.0.1:8000";

const App = () => {
  const [activeTab, setActiveTab] = useState('overview');
  const [isDarkMode, setIsDarkMode] = useState(true);
  const [systemInfo, setSystemInfo] = useState({ hostname: 'Detecting...', processor: '--' });
  const [metrics, setMetrics] = useState({ latest: { anomaly_score: 0, bytes_sent: 0, bytes_recv: 0 }, history: [], alerts: [] });
  const [connections, setConnections] = useState([]);
  const [processStats, setProcessStats] = useState({});
  const [mitreCoverage, setMitreCoverage] = useState([]);
  const [zeroTrust, setZeroTrust] = useState({ overall_score: 0, layer_scores: {} });
  const [baseline, setBaseline] = useState({ learning_progress: 0, learned: false, metrics: {} });
  const [agentStatus, setAgentStatus] = useState('Online');
  const [traceData, setTraceData] = useState({
    network: { detections: [], detection_count: 0, connections_scanned: 0, response_mode: 'monitor', status: 'loading' },
    email: { emails_analyzed: 0, threats_blocked: 0, phishing_detected: 0, status: 'loading' },
    saas: { insider_threats_detected: 0, compromised_credentials_detected: 0, monitored_apps: [], status: 'loading' },
    autonomous: { mode: 'monitor', pol_confidence: 0, active_threats_mitigated: 0, summary: {} }
  });
  const [chatMessages, setChatMessages] = useState([
    { role: 'ai', text: 'Hello! I am Jump. I have analysed your system profile and I am enforcing your normal Pattern of Life. Everything looks stable. How can I help you today?' }
  ]);
  const [chatInput, setChatInput] = useState('');
  const [isSending, setIsSending] = useState(false);
  const chatBoxRef = useRef(null);

  useEffect(() => {
    const fetchData = async () => {
      try {
        // System Info (Only once)
        if (systemInfo.hostname === 'Detecting...') {
          const infoRes = await fetch(`${API_BASE}/api/system-info`);
          const info = await infoRes.json();
          setSystemInfo(info);
        }

        // Fetch everything in parallel
        const [mRes, cRes, pRes, miRes, ztRes, blRes, tnRes, teRes, tsRes, arRes] = await Promise.all([
          fetch(`${API_BASE}/api/metrics`).then(r => r.json()),
          fetch(`${API_BASE}/api/connections`).then(r => r.json()),
          fetch(`${API_BASE}/api/process-stats`).then(r => r.json()),
          fetch(`${API_BASE}/api/mitre-coverage`).then(r => r.json()),
          fetch(`${API_BASE}/api/zero-trust`).then(r => r.json()),
          fetch(`${API_BASE}/api/baseline`).then(r => r.json()),
          fetch(`${API_BASE}/api/trace-network`).then(r => r.json()).catch(() => ({})),
          fetch(`${API_BASE}/api/trace-email`).then(r => r.json()).catch(() => ({})),
          fetch(`${API_BASE}/api/trace-saas`).then(r => r.json()).catch(() => ({})),
          fetch(`${API_BASE}/api/autonomous-response-status`).then(r => r.json()).catch(() => ({}))
        ]);

        setMetrics(mRes);
        setConnections(cRes);
        setProcessStats(pRes);
        setMitreCoverage(miRes);
        setZeroTrust(ztRes);
        setBaseline(blRes);
        setTraceData({ network: tnRes, email: teRes, saas: tsRes, autonomous: arRes });
        setAgentStatus('Online');
      } catch (err) {
        console.error("Update failed", err);
        setAgentStatus('Offline');
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 2000);
    return () => clearInterval(interval);
  }, [systemInfo.hostname]);

  useEffect(() => {
    if (chatBoxRef.current) {
      chatBoxRef.current.scrollTop = chatBoxRef.current.scrollHeight;
    }
  }, [chatMessages]);

  const sendMessage = async () => {
    if (!chatInput.trim() || isSending) return;

    const userMsg = chatInput.trim();
    setChatMessages(prev => [...prev, { role: 'user', text: userMsg }]);
    setChatInput('');
    setIsSending(true);

    try {
      const res = await fetch(`${API_BASE}/api/ai-chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: userMsg })
      });
      const data = await res.json();
      setChatMessages(prev => [...prev, { role: 'ai', text: data.response }]);
    } catch (err) {
      setChatMessages(prev => [...prev, { role: 'ai', text: 'Communication error. Is the agent running?', error: true }]);
    } finally {
      setIsSending(false);
    }
  };

  const threatScore = metrics.latest.anomaly_score || 0;
  const getThreatLabel = () => {
    if (threatScore > 70) return { text: 'CRITICAL', class: 'bg-red-500/10 text-red-500 border border-red-500/20' };
    if (threatScore > 30) return { text: 'WARNING', class: 'bg-amber-500/10 text-amber-500 border border-amber-500/20' };
    return { text: 'SAFE', class: 'bg-green-500/10 text-green-500 border border-green-500/20' };
  };
  const threatLabel = getThreatLabel();
  const themeClass = isDarkMode ? 'bg-[#0a0b10] text-[#f8fafc]' : 'bg-slate-50 text-slate-900';
  const cardClass = isDarkMode ? 'bg-[#151921]/80 border-white/5' : 'bg-white border-slate-200 shadow-sm';
  const textMuted = isDarkMode ? 'text-slate-500' : 'text-slate-400';
  const textMain = isDarkMode ? 'text-slate-200' : 'text-slate-700';

  return (
    <div className={`p-6 min-h-screen font-['Outfit'] transition-colors duration-500 ${themeClass}`}>
      {/* Navbar */}
      <nav className="flex items-center justify-between mb-8 px-4">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 bg-blue-600 rounded-xl flex items-center justify-center shadow-lg shadow-blue-900/20">
            <i className="fas fa-shield-halved text-white text-xl"></i>
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight">Jump</h1>
            <p className={`text-[10px] font-bold uppercase tracking-widest ${textMuted}`}>NEURAL DEFENSE INTELLIGENCE v4.0</p>
          </div>
        </div>

        <div className="flex items-center gap-6">
          <button
            onClick={() => setIsDarkMode(!isDarkMode)}
            className={`w-10 h-10 rounded-xl flex items-center justify-center transition-all ${isDarkMode ? 'bg-white/5 text-yellow-400 hover:bg-white/10' : 'bg-slate-200 text-slate-600 hover:bg-slate-300'}`}
          >
            <i className={`fas ${isDarkMode ? 'fa-sun' : 'fa-moon'}`}></i>
          </button>
          <div className={`flex items-center gap-2 px-4 py-2 border rounded-2xl text-sm ${cardClass}`}>
            <span className={`w-2 h-2 rounded-full ${agentStatus === 'Online' ? 'bg-green-500 animate-pulse' : 'bg-red-500'}`}></span>
            <span className={isDarkMode ? 'text-slate-300' : 'text-slate-600'}>Agent {agentStatus}</span>
          </div>
          <div className={`flex items-center gap-4 ${textMuted}`}>
            <i className="fas fa-bell cursor-pointer hover:text-blue-500 transition-colors"></i>
            <i className="fas fa-cog cursor-pointer hover:text-blue-500 transition-colors"></i>
            <div className={`w-8 h-8 rounded-full flex items-center justify-center border ${isDarkMode ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-200'}`}>
              <i className="fas fa-user text-xs"></i>
            </div>
          </div>
        </div>
      </nav>

      <div className="grid grid-cols-12 gap-6">
        {/* Sidebar / Navigation */}
        <div className="col-span-12 lg:col-span-2 space-y-2">
          <div className={`backdrop-blur-xl border rounded-3xl p-3 space-y-1 ${cardClass}`}>
            <button
              onClick={() => setActiveTab('overview')}
              className={`w-full text-left px-4 py-3 rounded-xl transition-all flex items-center gap-3 ${activeTab === 'overview' ? 'bg-blue-600/10 text-blue-400 font-semibold' : `hover:bg-blue-600/5 ${isDarkMode ? 'text-slate-400' : 'text-slate-600'}`}`}
            >
              <i className="fas fa-grid-2"></i> Overview
            </button>
            <button
              onClick={() => setActiveTab('network')}
              className={`w-full text-left px-4 py-3 rounded-xl transition-all flex items-center gap-3 ${activeTab === 'network' ? 'bg-blue-600/10 text-blue-400 font-semibold' : `hover:bg-blue-600/5 ${isDarkMode ? 'text-slate-400' : 'text-slate-600'}`}`}
            >
              <i className="fas fa-network-wired"></i> Network
            </button>
            <button
              onClick={() => setActiveTab('intelligence')}
              className={`w-full text-left px-4 py-3 rounded-xl transition-all flex items-center gap-3 ${activeTab === 'intelligence' ? 'bg-blue-600/10 text-blue-400 font-semibold' : `hover:bg-blue-600/5 ${isDarkMode ? 'text-slate-400' : 'text-slate-600'}`}`}
            >
              <i className="fas fa-brain"></i> Intelligence
            </button>
            <button
              onClick={() => setActiveTab('trace')}
              className={`w-full text-left px-4 py-3 rounded-xl transition-all flex items-center gap-3 ${activeTab === 'trace' ? 'bg-purple-600/10 text-purple-400 font-semibold' : `hover:bg-purple-600/5 ${isDarkMode ? 'text-slate-400' : 'text-slate-600'}`}`}
            >
              <i className="fas fa-crosshairs"></i> Trace Defense
            </button>
          </div>

          <div className="bg-[#151921]/80 backdrop-blur-xl border border-white/5 rounded-3xl p-5 mt-6">
            <h3 className="text-xs font-bold text-slate-500 uppercase tracking-widest mb-4">System Profile</h3>
            <div className="space-y-4">
              <div>
                <p className="text-[10px] text-slate-500 uppercase font-medium">Hostname</p>
                <p className="text-sm font-semibold text-slate-200">{systemInfo.hostname}</p>
              </div>
              <div>
                <p className="text-[10px] text-slate-500 uppercase font-medium">Processor</p>
                <p className="text-xs text-slate-300 truncate">{systemInfo.processor}</p>
              </div>
              <div>
                <p className="text-[10px] text-slate-500 uppercase font-medium">Protection</p>
                <p className="text-xs font-bold text-green-500">Active</p>
              </div>
            </div>
          </div>
        </div>

        {/* Main Content */}
        <div className="col-span-12 lg:col-span-7 space-y-6">
          {activeTab === 'overview' && (
            <>
              {/* Metric Cards */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div className={`backdrop-blur-xl border rounded-3xl p-6 transition-all hover:-translate-y-1 hover:border-blue-500/50 hover:shadow-2xl hover:shadow-blue-500/20 ${cardClass}`}>
                  <div className="flex justify-between items-start mb-4">
                    <div className="w-10 h-10 rounded-lg bg-red-500/10 flex items-center justify-center">
                      <i className="fas fa-skull-crossbones text-red-500"></i>
                    </div>
                    <span className={`text-[10px] font-bold uppercase tracking-tighter ${textMuted}`}>Threat Score</span>
                  </div>
                  <h2 className="text-3xl font-bold mb-1">{threatScore}</h2>
                  <div className="flex items-center gap-2">
                    <span className={`text-xs px-2 py-0.5 rounded-full font-bold ${threatLabel.class}`}>{threatLabel.text}</span>
                    <span className={`text-[10px] ${textMuted}`}>Real-time Anomaly</span>
                  </div>
                </div>

                <div className={`backdrop-blur-xl border rounded-3xl p-6 transition-all hover:-translate-y-1 hover:border-blue-500/50 hover:shadow-2xl hover:shadow-blue-500/20 ${cardClass}`}>
                  <div className="flex justify-between items-start mb-4">
                    <div className="w-10 h-10 rounded-lg bg-blue-500/10 flex items-center justify-center">
                      <i className="fas fa-fingerprint text-blue-500"></i>
                    </div>
                    <span className={`text-[10px] font-bold uppercase tracking-tighter ${textMuted}`}>Zero Trust</span>
                  </div>
                  <h2 className="text-3xl font-bold mb-1">{zeroTrust.overall_score || '--'}</h2>
                  <div className="flex items-center gap-2">
                    <div className={`flex-1 h-1.5 rounded-full overflow-hidden ${isDarkMode ? 'bg-slate-800' : 'bg-slate-100'}`}>
                      <div className="h-full bg-blue-500 transition-all duration-1000" style={{ width: `${zeroTrust.overall_score || 0}%` }}></div>
                    </div>
                    <span className="text-xs font-bold text-blue-500">{zeroTrust.overall_score || 0}%</span>
                  </div>
                </div>

                <div className={`backdrop-blur-xl border rounded-3xl p-6 transition-all hover:-translate-y-1 hover:border-blue-500/50 hover:shadow-2xl hover:shadow-blue-500/20 ${cardClass}`}>
                  <div className="flex justify-between items-start mb-4">
                    <div className="w-10 h-10 rounded-lg bg-cyan-500/10 flex items-center justify-center">
                      <i className="fas fa-wave-square text-cyan-500"></i>
                    </div>
                    <span className={`text-[10px] font-bold uppercase tracking-tighter ${textMuted}`}>Baseline</span>
                  </div>
                  <h2 className="text-3xl font-bold mb-1">{baseline.learning_progress}%</h2>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] font-bold text-cyan-500 uppercase">{baseline.learned ? "CONVERGED" : "LEARNING..."}</span>
                  </div>
                </div>
              </div>

              {/* Charts Section */}
              <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
                <div className="flex justify-between items-center mb-6">
                  <h3 className="font-bold text-lg">Network Behavior <span className={`${textMuted} font-normal text-sm ml-2`}>Historical Flow</span></h3>
                </div>
                <div className="h-[300px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={metrics.history}>
                      <defs>
                        <linearGradient id="colorSent" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                          <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="colorRecv" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.3} />
                          <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke={isDarkMode ? "rgba(255,255,255,0.03)" : "rgba(0,0,0,0.05)"} vertical={false} />
                      <XAxis dataKey="timestamp" hide />
                      <YAxis tick={{ fill: isDarkMode ? '#64748b' : '#94a3b8', fontSize: 10 }} axisLine={false} tickLine={false} />
                      <Tooltip
                        contentStyle={{ backgroundColor: isDarkMode ? '#151921' : '#ffffff', border: `1px solid ${isDarkMode ? 'rgba(255,255,255,0.05)' : 'rgba(0,0,0,0.05)'}`, borderRadius: '12px', color: isDarkMode ? '#f8fafc' : '#0f172a' }}
                        itemStyle={{ fontSize: '12px' }}
                      />
                      <Area type="monotone" dataKey="bytes_sent" name="Upload (KB/s)" stroke="#3b82f6" fillOpacity={1} fill="url(#colorSent)" strokeWidth={2} />
                      <Area type="monotone" dataKey="bytes_recv" name="Download (KB/s)" stroke="#06b6d4" fillOpacity={1} fill="url(#colorRecv)" strokeWidth={2} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </>
          )}

          {activeTab === 'network' && (
            <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
              <h3 className="font-bold text-lg mb-6">Live Network Connections</h3>
              <div className="overflow-x-auto custom-scrollbar">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className={`${textMuted} border-b ${isDarkMode ? 'border-white/5' : 'border-slate-100'}`}>
                      <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Process</th>
                      <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Remote IP</th>
                      <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Port</th>
                      <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Duration</th>
                      <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Trust</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDarkMode ? 'divide-white/5' : 'divide-slate-100'}`}>
                    {connections.length > 0 ? connections.map((c, i) => (
                      <tr key={i} className={`group transition-all ${isDarkMode ? 'hover:bg-white/5' : 'hover:bg-slate-50'}`}>
                        <td className={`py-4 font-medium ${isDarkMode ? 'text-slate-200' : 'text-slate-700'}`}>{c.process}</td>
                        <td className={`py-4 font-mono ${textMuted}`}>{c.remote_ip || '---'}</td>
                        <td className={`py-4 ${textMuted}`}>{c.remote_port}</td>
                        <td className={`py-4 ${textMuted}`}>{c.duration}s</td>
                        <td className="py-4">
                          <div className="flex items-center gap-3">
                            <div className={`flex-1 w-20 h-1 rounded-full overflow-hidden ${isDarkMode ? 'bg-slate-800' : 'bg-slate-100'}`}>
                              <div className={`h-full transition-all ${c.trust_score > 80 ? 'bg-green-500' : c.trust_score > 50 ? 'bg-amber-500' : 'bg-red-500'}`} style={{ width: `${c.trust_score}%` }}></div>
                            </div>
                            <span className={`text-[10px] font-bold ${c.trust_score > 80 ? 'text-green-500' : c.trust_score > 50 ? 'text-amber-500' : 'text-red-500'}`}>{c.trust_score}%</span>
                          </div>
                        </td>
                      </tr>
                    )) : (
                      <tr>
                        <td colSpan="5" className="py-10 text-center text-slate-500 italic">No active connections detected</td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === 'intelligence' && (
            <div className="space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
                  <h3 className="font-bold text-sm mb-4 uppercase tracking-wider text-blue-400">Baseline Statistics</h3>
                  <div className="space-y-4">
                    {Object.entries(baseline.metrics || {}).map(([key, m]) => (
                      <div key={key} className={`flex justify-between items-center p-3 rounded-xl border ${isDarkMode ? 'bg-white/5 border-white/5' : 'bg-slate-50 border-slate-100'}`}>
                        <div>
                          <p className={`text-[10px] uppercase font-bold ${textMuted}`}>{key.replace('_', ' ')}</p>
                          <p className="text-sm font-semibold">{m.current} <span className={`text-[10px] ${textMuted}`}>avg {m.mean}</span></p>
                        </div>
                        <div className={`text-xs font-bold px-2 py-1 rounded-lg ${Math.abs(m.z_score) > 2 ? 'bg-red-500/10 text-red-500' : 'bg-green-500/10 text-green-500'}`}>
                          Z: {m.z_score}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
                  <h3 className="font-bold text-sm mb-4 uppercase tracking-wider text-cyan-400">MITRE Coverage</h3>
                  <div className="space-y-2">
                    {mitreCoverage.map((m, i) => (
                      <div key={i} className={`flex justify-between items-center p-3 transition-all rounded-xl border ${isDarkMode ? 'hover:bg-white/5 border-white/5' : 'hover:bg-slate-50 border-slate-100'}`}>
                        <div className="flex items-center gap-3">
                          <span className={`text-[10px] font-bold ${textMuted}`}>{m.id}</span>
                          <span className={`text-xs font-medium ${isDarkMode ? 'text-slate-300' : 'text-slate-600'}`}>{m.name}</span>
                        </div>
                        <span className="bg-cyan-500/10 text-cyan-500 text-[10px] px-2 py-1 rounded-full font-bold">X {m.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
                <h3 className="font-bold text-lg mb-6">Top Process Intelligence</h3>
                <div className="overflow-x-auto custom-scrollbar">
                  <table className="w-full text-left text-sm">
                    <thead>
                      <tr className={`${textMuted} border-b ${isDarkMode ? 'border-white/5' : 'border-slate-100'}`}>
                        <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Process</th>
                        <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider text-center">Conns</th>
                        <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Tx / Rx</th>
                        <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Ports</th>
                        <th className="pb-3 font-semibold uppercase text-[10px] tracking-wider">Score</th>
                      </tr>
                    </thead>
                    <tbody className={`divide-y ${isDarkMode ? 'divide-white/5' : 'divide-slate-100'}`}>
                      {Object.entries(processStats).map(([name, p], i) => (
                        <tr key={i} className={`group transition-all ${isDarkMode ? 'hover:bg-white/5' : 'hover:bg-slate-50'}`}>
                          <td className={`py-4 font-bold ${isDarkMode ? 'text-slate-200' : 'text-slate-700'}`}>{name}</td>
                          <td className={`py-4 text-center font-mono ${textMuted}`}>{p.connection_count}</td>
                          <td className={`py-4 text-xs ${textMuted}`}>{Math.round(p.bytes_sent / 1024)}K / {Math.round(p.bytes_recv / 1024)}K</td>
                          <td className={`py-4 text-[10px] ${textMuted}`}>{p.active_ports.join(', ')}</td>
                          <td className="py-4">
                            <span className={`text-[10px] font-bold px-2 py-1 rounded-full ${p.trust_score > 80 ? 'bg-green-500/10 text-green-500' : 'bg-red-500/10 text-red-500'}`}>
                              {p.trust_score}%
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'trace' && (
            <div className="space-y-6">
              {/* Autonomous Response Engine */}
              <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass} border-purple-500/20`}>
                <div className="flex items-center justify-between mb-4">
                  <div className="flex items-center gap-3">
                    <div className="w-10 h-10 rounded-xl bg-purple-500/10 flex items-center justify-center">
                      <i className="fas fa-robot text-purple-400"></i>
                    </div>
                    <div>
                      <h3 className="font-bold text-base">Autonomous Response Engine</h3>
                      <p className={`text-xs ${textMuted}`}>POL-driven surgical threat mitigation</p>
                    </div>
                  </div>
                  <span className={`text-xs px-3 py-1 rounded-full font-bold uppercase ${traceData.autonomous?.mode === 'active' ? 'bg-green-500/10 text-green-400' :
                    traceData.autonomous?.mode === 'simulate' ? 'bg-amber-500/10 text-amber-400' :
                      'bg-blue-500/10 text-blue-400'
                    }`}>{traceData.autonomous?.mode || 'monitor'}</span>
                </div>
                <div className="grid grid-cols-3 gap-4">
                  <div className={`rounded-xl p-4 text-center ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                    <p className="text-2xl font-bold text-purple-400">{traceData.autonomous?.pol_confidence || 0}%</p>
                    <p className={`text-[10px] uppercase font-bold mt-1 ${textMuted}`}>POL Confidence</p>
                  </div>
                  <div className={`rounded-xl p-4 text-center ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                    <p className="text-2xl font-bold text-red-400">{traceData.autonomous?.active_threats_mitigated || 0}</p>
                    <p className={`text-[10px] uppercase font-bold mt-1 ${textMuted}`}>Active Blocks</p>
                  </div>
                  <div className={`rounded-xl p-4 text-center ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                    <p className="text-2xl font-bold text-cyan-400">{traceData.autonomous?.summary?.total_responses || 0}</p>
                    <p className={`text-[10px] uppercase font-bold mt-1 ${textMuted}`}>Responses (1h)</p>
                  </div>
                </div>
              </div>

              {/* Trace Network */}
              <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
                <div className="flex items-center gap-3 mb-5">
                  <div className="w-10 h-10 rounded-xl bg-blue-500/10 flex items-center justify-center">
                    <i className="fas fa-network-wired text-blue-400"></i>
                  </div>
                  <div>
                    <h3 className="font-bold text-base">Trace Network</h3>
                    <p className={`text-xs ${textMuted}`}>Lateral movement · Data exfiltration · IoT</p>
                  </div>
                  <span className="ml-auto text-[10px] bg-green-500/10 text-green-400 px-3 py-1 rounded-full font-bold">ACTIVE</span>
                </div>
                <div className="grid grid-cols-3 gap-3 mb-4">
                  <div className={`rounded-xl p-3 text-center ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                    <p className="text-xl font-bold text-red-400">{traceData.network?.detection_count || 0}</p>
                    <p className={`text-[10px] uppercase font-bold ${textMuted}`}>Detections</p>
                  </div>
                  <div className={`rounded-xl p-3 text-center ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                    <p className="text-xl font-bold">{traceData.network?.connections_scanned || 0}</p>
                    <p className={`text-[10px] uppercase font-bold ${textMuted}`}>Scanned</p>
                  </div>
                  <div className={`rounded-xl p-3 text-center ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                    <p className={`text-xs font-bold uppercase pt-2 ${traceData.network?.response_mode === 'active' ? 'text-green-400' : 'text-blue-400'
                      }`}>{traceData.network?.response_mode || 'monitor'}</p>
                    <p className={`text-[10px] uppercase font-bold ${textMuted}`}>Response</p>
                  </div>
                </div>
                {traceData.network?.detections?.length > 0 ? (
                  <div className="space-y-2">
                    {traceData.network.detections.map((d, i) => (
                      <div key={i} className={`flex items-center justify-between p-3 rounded-xl border-l-4 border-red-500 ${isDarkMode ? 'bg-red-500/5' : 'bg-red-50'}`}>
                        <div>
                          <p className="text-sm font-bold text-red-400">{d.type}</p>
                          <p className={`text-[10px] ${textMuted}`}>{d.connection?.process} → {d.connection?.remote_ip}:{d.connection?.remote_port}</p>
                        </div>
                        <span className="text-[10px] bg-red-500/10 text-red-400 px-2 py-1 rounded-full font-bold">{d.confidence}% conf.</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className={`text-center py-6 ${textMuted} text-sm opacity-60`}>
                    <i className="fas fa-shield-check text-2xl mb-2"></i>
                    <p>No lateral movement or exfiltration detected</p>
                  </div>
                )}
              </div>

              {/* Trace Email & SaaS side by side */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
                  <div className="flex items-center gap-3 mb-5">
                    <div className="w-10 h-10 rounded-xl bg-amber-500/10 flex items-center justify-center">
                      <i className="fas fa-envelope-open-text text-amber-400"></i>
                    </div>
                    <div>
                      <h3 className="font-bold text-base">Trace Email</h3>
                      <p className={`text-xs ${textMuted}`}>Phishing · Spoofing · Attachments</p>
                    </div>
                    <span className="ml-auto text-[10px] bg-green-500/10 text-green-400 px-3 py-1 rounded-full font-bold">ACTIVE</span>
                  </div>
                  <div className="space-y-3">
                    {[['Emails Analysed', traceData.email?.emails_analyzed || 0, 'text-slate-300'],
                    ['Threats Blocked', traceData.email?.threats_blocked || 0, 'text-red-400'],
                    ['Phishing Detected', traceData.email?.phishing_detected || 0, 'text-amber-400']
                    ].map(([label, val, color]) => (
                      <div key={label} className={`flex justify-between items-center p-3 rounded-xl ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                        <span className={`text-xs ${textMuted}`}>{label}</span>
                        <span className={`text-sm font-bold ${color}`}>{val}</span>
                      </div>
                    ))}
                  </div>
                  <p className={`text-[10px] mt-4 italic ${textMuted}`}>{traceData.email?.note}</p>
                </div>

                <div className={`backdrop-blur-xl border rounded-3xl p-6 ${cardClass}`}>
                  <div className="flex items-center gap-3 mb-5">
                    <div className="w-10 h-10 rounded-xl bg-cyan-500/10 flex items-center justify-center">
                      <i className="fas fa-cloud text-cyan-400"></i>
                    </div>
                    <div>
                      <h3 className="font-bold text-base">Trace SaaS</h3>
                      <p className={`text-xs ${textMuted}`}>Credential · Insider · Cloud apps</p>
                    </div>
                    <span className="ml-auto text-[10px] bg-green-500/10 text-green-400 px-3 py-1 rounded-full font-bold">ACTIVE</span>
                  </div>
                  <div className="space-y-3 mb-4">
                    {[['Insider Threats', traceData.saas?.insider_threats_detected || 0, 'text-red-400'],
                    ['Credential Flags', traceData.saas?.compromised_credentials_detected || 0, 'text-amber-400']
                    ].map(([label, val, color]) => (
                      <div key={label} className={`flex justify-between items-center p-3 rounded-xl ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'}`}>
                        <span className={`text-xs ${textMuted}`}>{label}</span>
                        <span className={`text-sm font-bold ${color}`}>{val}</span>
                      </div>
                    ))}
                  </div>
                  <div>
                    <p className={`text-[10px] uppercase font-bold mb-2 ${textMuted}`}>Monitored Apps</p>
                    <div className="flex flex-wrap gap-2">
                      {(traceData.saas?.monitored_apps || []).map(app => (
                        <span key={app} className="text-[10px] bg-cyan-500/10 text-cyan-400 px-2 py-1 rounded-full font-bold">{app}</span>
                      ))}
                    </div>
                  </div>
                  <p className={`text-[10px] mt-4 italic ${textMuted}`}>{traceData.saas?.note}</p>
                </div>
              </div>
            </div>
          )}

          {/* AI Insight Panel (Always visible at the bottom) */}
          <div className={`backdrop-blur-xl border rounded-3xl p-6 transition-all duration-500 ${cardClass} ${isDarkMode ? 'bg-gradient-to-br from-blue-900/10 to-transparent' : 'bg-gradient-to-br from-blue-50 to-transparent'}`}>
            <div className="flex items-center gap-4 mb-6">
              <div className="w-12 h-12 rounded-2xl bg-blue-600 flex items-center justify-center shadow-lg shadow-blue-500/20">
                <i className="fas fa-robot text-white text-xl"></i>
              </div>
              <div>
                <h3 className="font-bold text-lg">AI Cognitive Analyst</h3>
                <p className={`text-sm ${textMuted}`}>Ask anything about your system security</p>
              </div>
            </div>

            <div ref={chatBoxRef} className="h-[400px] overflow-y-auto space-y-4 mb-4 pr-2 custom-scrollbar">
              {chatMessages.map((msg, idx) => (
                <div key={idx} className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                  <div className={`p-4 rounded-2xl max-w-[80%] border ${msg.role === 'user'
                    ? 'bg-blue-600 border-blue-500 text-white rounded-tr-none shadow-md'
                    : msg.error
                      ? 'bg-red-500/10 border-red-500/20 text-red-500'
                      : `${isDarkMode ? 'bg-white/5 border-white/5 text-slate-300' : 'bg-slate-100 border-slate-200 text-slate-700'} rounded-tl-none`
                    }`}>
                    <p className="text-sm leading-relaxed whitespace-pre-wrap">{msg.text}</p>
                  </div>
                </div>
              ))}
            </div>

            <div className="relative">
              <input
                type="text"
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && sendMessage()}
                placeholder="Check my game compatibility or ask about a port..."
                className={`w-full border rounded-xl px-5 py-4 text-sm focus:outline-none focus:border-blue-500 transition-all pr-12 ${isDarkMode ? 'bg-slate-900/50 border-slate-800 text-white' : 'bg-slate-50 border-slate-200 text-slate-900'}`}
              />
              <button
                onClick={sendMessage}
                disabled={isSending}
                className="absolute right-3 top-3 w-10 h-10 bg-blue-600 rounded-lg flex items-center justify-center hover:bg-blue-500 transition-all disabled:opacity-50"
              >
                {isSending ? (
                  <i className="fas fa-spinner fa-spin text-xs text-white"></i>
                ) : (
                  <i className="fas fa-paper-plane text-xs text-white"></i>
                )}
              </button>
            </div>
          </div>
        </div>

        {/* Right Column / Alerts */}
        <div className="col-span-12 lg:col-span-3 space-y-6">
          <div className={`backdrop-blur-xl border rounded-3xl p-6 h-full min-h-[600px] flex flex-col ${cardClass}`}>
            <div className="flex justify-between items-center mb-6">
              <h3 className="font-bold text-lg">Live Alerts</h3>
              <span className="bg-red-500/20 text-red-500 text-[10px] px-2 py-0.5 rounded-full font-bold uppercase">
                {metrics.alerts.length} NEW
              </span>
            </div>

            <div className="space-y-4 flex-1 overflow-y-auto pr-2 custom-scrollbar">
              {metrics.alerts.length === 0 ? (
                <div className={`text-center py-20 opacity-40 ${textMuted}`}>
                  <i className="fas fa-shield-check text-4xl mb-4"></i>
                  <p className="text-sm">No threats detected</p>
                </div>
              ) : (
                metrics.alerts.map((alert, idx) => (
                  <div key={idx} className={`p-4 border-l-4 rounded-xl ${isDarkMode ? 'bg-white/5' : 'bg-slate-50'} ${alert.score > 70 ? 'border-red-500' : 'border-amber-500'}`}>
                    <div className="flex justify-between items-start mb-2">
                      <span className={`text-[10px] font-bold uppercase ${textMuted}`}>{alert.timestamp}</span>
                      <span className={`text-[10px] font-bold uppercase ${alert.score > 70 ? 'text-red-500' : 'text-amber-500'}`}>Score: {alert.score}</span>
                    </div>
                    <h4 className={`text-sm font-bold mb-1 ${isDarkMode ? 'text-slate-200' : 'text-slate-700'}`}>{alert.title}</h4>
                    <p className={`text-xs line-clamp-2 ${textMuted}`}>{alert.detail}</p>
                  </div>
                ))
              )}
            </div>

            <div className={`mt-6 pt-6 border-t ${isDarkMode ? 'border-white/5' : 'border-slate-100'}`}>
              <h4 className={`text-xs font-bold uppercase tracking-widest mb-4 ${textMuted}`}>Global Intelligence</h4>
              <div className={`${isDarkMode ? 'bg-blue-900/10 border-blue-500/10' : 'bg-blue-50 border-blue-100'} rounded-xl p-4 border`}>
                <div className="flex items-center gap-3 mb-2">
                  <i className="fas fa-globe-americas text-blue-500 text-sm"></i>
                  <span className={`text-xs font-bold ${isDarkMode ? 'text-blue-400' : 'text-blue-600'}`}>Cross-System Sync</span>
                </div>
                <p className={`text-[10px] leading-relaxed ${isDarkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                  Learning from 1,240 other Jump nodes. Current global threat level is <span className="text-green-500 font-bold uppercase">Low</span>.
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <style>{`
        .custom-scrollbar::-webkit-scrollbar {
          width: 6px;
        }
        .custom-scrollbar::-webkit-scrollbar-track {
          background: transparent;
        }
        .custom-scrollbar::-webkit-scrollbar-thumb {
          background: ${isDarkMode ? 'rgba(255, 255, 255, 0.05)' : 'rgba(0, 0, 0, 0.1)'};
          border-radius: 10px;
        }
        .custom-scrollbar::-webkit-scrollbar-thumb:hover {
          background: ${isDarkMode ? 'rgba(255, 255, 255, 0.1)' : 'rgba(0, 0, 0, 0.2)'};
        }
      `}</style>
    </div>
  );
};

export default App;
