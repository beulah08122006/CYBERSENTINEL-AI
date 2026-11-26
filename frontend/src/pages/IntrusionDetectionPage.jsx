import React, { useEffect, useState } from 'react'
import { UserCheck } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { Panel, SeverityBadge, SourceProvenanceBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function IntrusionDetectionPage() {
  const { canAct } = useAuth()
  const [events, setEvents] = useState([])
  const [form, setForm] = useState({
    user_identifier: 'svc-backup',
    source_ip: '91.132.147.88',
    destination_host: 'idp-core-01.corp.local',
    failed_login_freq: 19,
    login_hour_deviation: 8.5,
    ip_change_freq: 4,
    device_change_freq: 2,
    access_pattern_deviation: 0.88,
    session_velocity_score: 7.9,
    run_agents: true,
  })
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)

  const loadEvents = () => {
    api.get('/api/login/events').then((r) => setEvents(r.data.events || [])).catch(() => {})
  }

  useEffect(() => {
    loadEvents()
  }, [])

  const handleAnalyze = async (e) => {
    e.preventDefault()
    setLoading(true)
    try {
      const res = await api.post('/api/login/analyze', {
        ...form,
        failed_login_freq: Number(form.failed_login_freq),
        login_hour_deviation: Number(form.login_hour_deviation),
        ip_change_freq: Number(form.ip_change_freq),
        device_change_freq: Number(form.device_change_freq),
        access_pattern_deviation: Number(form.access_pattern_deviation),
        session_velocity_score: Number(form.session_velocity_score),
      })
      setResult(res.data)
      loadEvents()
    } finally {
      setLoading(false)
    }
  }

  const ml = result?.ml_analysis

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Intrusion Detection Center</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          AUTHENTICATION ANOMALY MONITORING · ISOLATION FOREST SCORING · ACCOUNT RISK ANALYSIS
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Login Behavioral Telemetry Probe" className="lg:col-span-5">
          <form onSubmit={handleAnalyze} className="space-y-2.5 text-[12px]">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Account</label>
                <input
                  value={form.user_identifier}
                  onChange={(e) => setForm({ ...form, user_identifier: e.target.value })}
                  className="soc-input w-full px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Source IP</label>
                <input
                  value={form.source_ip}
                  onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
                  className="soc-input w-full px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Failed Logins</label>
                <input type="number" value={form.failed_login_freq} onChange={(e) => setForm({ ...form, failed_login_freq: e.target.value })} className="soc-input w-full px-2 py-1 font-mono" />
              </div>
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Hour Dev (h)</label>
                <input type="number" step="0.5" value={form.login_hour_deviation} onChange={(e) => setForm({ ...form, login_hour_deviation: e.target.value })} className="soc-input w-full px-2 py-1 font-mono" />
              </div>
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">IP Changes</label>
                <input type="number" value={form.ip_change_freq} onChange={(e) => setForm({ ...form, ip_change_freq: e.target.value })} className="soc-input w-full px-2 py-1 font-mono" />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Device Shifts</label>
                <input type="number" value={form.device_change_freq} onChange={(e) => setForm({ ...form, device_change_freq: e.target.value })} className="soc-input w-full px-2 py-1 font-mono" />
              </div>
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Access Dev (0-1)</label>
                <input type="number" step="0.05" value={form.access_pattern_deviation} onChange={(e) => setForm({ ...form, access_pattern_deviation: e.target.value })} className="soc-input w-full px-2 py-1 font-mono" />
              </div>
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Velocity</label>
                <input type="number" step="0.1" value={form.session_velocity_score} onChange={(e) => setForm({ ...form, session_velocity_score: e.target.value })} className="soc-input w-full px-2 py-1 font-mono" />
              </div>
            </div>
            <button
              type="submit"
              disabled={!canAct || loading}
              className="w-full py-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white text-[12px] font-mono uppercase rounded-[2px]"
            >
              {loading ? 'Evaluating Isolation Forest...' : 'Evaluate Login Anomaly'}
            </button>
          </form>
        </Panel>

        <Panel title="Isolation Forest Anomaly Evaluation" className="lg:col-span-7">
          {!ml ? (
            <div className="h-44 flex flex-col items-center justify-center text-[#5F7492] font-mono text-[12px]">
              <UserCheck className="w-7 h-7 mb-2 text-[#22D3EE]/50" />
              Submit authentication telemetry to compute Isolation Forest anomaly score.
            </div>
          ) : (
            <div className="space-y-3 text-[12px]">
              <div className="grid grid-cols-4 gap-2">
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Verdict</div>
                  <div className={`text-[14px] font-mono font-bold uppercase ${ml.prediction === 'anomalous' ? 'text-[#EF4444]' : 'text-[#10B981]'}`}>
                    {ml.prediction}
                  </div>
                </div>
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Anomaly Score</div>
                  <div className="text-[14px] font-mono font-bold tabular-nums">{ml.anomaly_score}</div>
                </div>
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Risk Score</div>
                  <div className="text-[14px] font-mono font-bold tabular-nums text-[#FBBF24]">{ml.risk_score}/100</div>
                </div>
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Source</div>
                  <SourceProvenanceBadge source={ml.prediction_source} />
                </div>
              </div>
              <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                <div className="text-[10px] font-mono uppercase text-[#5F7492] mb-1">Detected Behavioral Indicators</div>
                <ul className="space-y-1 font-mono text-[11px] text-[#E6EEF8]">
                  {(ml.indicators || []).length ? ml.indicators.map((ind, i) => <li key={i}>• {ind}</li>) : <li>• No abnormal deviations triggered</li>}
                </ul>
              </div>
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Authentication Event Stream (Persisted)">
        <div className="overflow-x-auto">
          <table className="w-full text-[12px]">
            <thead>
              <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
                <th className="pb-1.5">Event</th>
                <th className="pb-1.5">Account</th>
                <th className="pb-1.5">Source IP</th>
                <th className="pb-1.5">Severity</th>
                <th className="pb-1.5">ML Verdict</th>
                <th className="pb-1.5">Status</th>
                <th className="pb-1.5 text-right">Detected UTC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B2D47]/50">
              {events.map((ev) => (
                <tr key={ev.id} className="hover:bg-[#132238]/40">
                  <td className="py-1.5 font-mono text-[#22D3EE]">{ev.event_code}</td>
                  <td className="py-1.5 font-mono">{ev.user_identifier}</td>
                  <td className="py-1.5 font-mono">{ev.source_ip}</td>
                  <td className="py-1.5"><SeverityBadge severity={ev.severity} /></td>
                  <td className="py-1.5 font-mono uppercase">{ev.ml_prediction?.label || ev.ml_prediction?.prediction || '—'}</td>
                  <td className="py-1.5"><StatusBadge status={ev.status} /></td>
                  <td className="py-1.5 text-right font-mono text-[11px] text-[#5F7492]">{formatUtc(ev.detected_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}
