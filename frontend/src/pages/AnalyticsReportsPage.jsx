import React, { useEffect, useState } from 'react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { FileDown } from 'lucide-react'
import api from '../services/api'
import { KpiTile, Panel, SeverityBadge, StatusBadge } from '../components/SocPrimitives'

export default function AnalyticsReportsPage() {
  const [overview, setOverview] = useState(null)
  const [reports, setReports] = useState([])

  useEffect(() => {
    Promise.all([api.get('/api/analytics/overview'), api.get('/api/reports')])
      .then(([oRes, rRes]) => {
        setOverview(oRes.data)
        setReports(rRes.data.reports || [])
      })
      .catch(() => {})
  }, [])

  const downloadPdf = async (code) => {
    const res = await api.get(`/api/reports/${code}/pdf`, { responseType: 'blob' })
    const url = URL.createObjectURL(res.data)
    const a = document.createElement('a')
    a.href = url
    a.download = `${code}_CyberSentinel_Report.pdf`
    a.click()
    URL.revokeObjectURL(url)
  }

  if (!overview) {
    return <div className="text-[12px] font-mono text-[#94A8C4]">Loading analytics...</div>
  }

  const sm = overview.summary_metrics

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Analytics & Reports</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          DETECTION TELEMETRY · AGENT LATENCY · HELD-OUT ML EVALUATION · REPORTLAB PDF EXPORT
        </p>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        <KpiTile label="Total Security Events" value={sm.total_events} accent="cyan" />
        <KpiTile label="Total Incidents" value={sm.total_incidents} accent="blue" />
        <KpiTile label="Resolution Rate" value={`${sm.resolution_rate_pct}%`} accent="green" />
        <KpiTile label="Avg Agent Step" value={`${sm.avg_investigation_ms}ms`} accent="amber" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Daily Events & Incidents Trend" className="lg:col-span-6">
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={overview.daily_series}>
                <CartesianGrid stroke="#1B2D47" strokeDasharray="3 3" />
                <XAxis dataKey="date" stroke="#5F7492" tick={{ fontSize: 10 }} />
                <YAxis stroke="#5F7492" tick={{ fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0A1220', border: '1px solid #1B2D47', fontSize: '12px' }} />
                <Line type="monotone" dataKey="events" stroke="#22D3EE" strokeWidth={2} />
                <Line type="monotone" dataKey="incidents" stroke="#EF4444" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <Panel title="Agent Execution Performance (Avg ms)" className="lg:col-span-6">
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={overview.agent_performance}>
                <CartesianGrid stroke="#1B2D47" strokeDasharray="3 3" />
                <XAxis dataKey="agent_name" stroke="#5F7492" tick={{ fontSize: 9 }} />
                <YAxis stroke="#5F7492" tick={{ fontSize: 10 }} />
                <Tooltip contentStyle={{ backgroundColor: '#0A1220', border: '1px solid #1B2D47', fontSize: '12px' }} />
                <Bar dataKey="avg_duration_ms" fill="#3B82F6" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Panel>
      </div>

      <Panel title="ML Model Evaluation Metrics (Held-Out Test Data)">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {Object.entries(overview.ml_evaluation || {}).map(([key, info]) => {
            const m = info.metrics
            return (
              <div key={key} className="p-3 bg-[#09111E] border border-[#1B2D47] space-y-2 text-[11px] font-mono">
                <div className="flex items-center justify-between">
                  <span className="text-[#22D3EE] font-semibold uppercase">{key}</span>
                  <span className={info.available ? 'text-[#10B981]' : 'text-[#F59E0B]'}>
                    {info.available ? 'TRAINED & LOADED' : 'NOT TRAINED'}
                  </span>
                </div>
                <div className="text-[#94A8C4]">{info.algorithm}</div>
                {m ? (
                  <div className="grid grid-cols-2 gap-1 pt-1 border-t border-[#1B2D47]">
                    <div>Precision: {m.precision}</div>
                    <div>Recall: {m.recall}</div>
                    <div>F1-Score: {m.f1_score}</div>
                    <div>Accuracy: {m.accuracy}</div>
                    <div className="col-span-2 text-[10px] text-[#5F7492]">
                      Test Rows: {m.test_rows} · CM: {JSON.stringify(m.confusion_matrix)}
                    </div>
                  </div>
                ) : (
                  <div className="text-[#5F7492]">Run train_all.py to compute metrics.</div>
                )}
              </div>
            )
          })}
        </div>
      </Panel>

      <Panel title="Incident PDF Reports">
        <table className="w-full text-[12px]">
          <thead>
            <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
              <th className="pb-1.5">Code</th>
              <th className="pb-1.5">Incident Title</th>
              <th className="pb-1.5">Severity</th>
              <th className="pb-1.5">Status</th>
              <th className="pb-1.5 text-right">PDF Report</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1B2D47]/50">
            {reports.map((r) => (
              <tr key={r.incident_code}>
                <td className="py-1.5 font-mono text-[#22D3EE]">{r.incident_code}</td>
                <td className="py-1.5">{r.title}</td>
                <td className="py-1.5"><SeverityBadge severity={r.severity} /></td>
                <td className="py-1.5"><StatusBadge status={r.status} /></td>
                <td className="py-1.5 text-right">
                  <button
                    onClick={() => downloadPdf(r.incident_code)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#2563EB] hover:bg-[#1D4ED8] text-white text-[10px] font-mono uppercase rounded-[2px]"
                  >
                    <FileDown className="w-3 h-3" /> Download PDF
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </div>
  )
}
