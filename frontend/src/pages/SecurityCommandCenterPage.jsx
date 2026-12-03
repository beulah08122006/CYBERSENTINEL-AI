import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { ArrowUpRight, RefreshCw } from 'lucide-react'
import api from '../services/api'
import { useSocSocket } from '../contexts/SocSocketContext'
import {
  KpiTile,
  Panel,
  SeverityBadge,
  SourceProvenanceBadge,
  StatusBadge,
} from '../components/SocPrimitives'
import { formatShortTime } from '../utils/formatters'

const SEV_COLORS = {
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#38BDF8',
}

export default function SecurityCommandCenterPage() {
  const { lastEvent, pollTick } = useSocSocket()
  const [stats, setStats] = useState(null)
  const [trends, setTrends] = useState(null)
  const [health, setHealth] = useState(null)
  const [loading, setLoading] = useState(true)

  const loadAll = async () => {
    try {
      const [sRes, tRes, hRes] = await Promise.all([
        api.get('/api/dashboard/stats'),
        api.get('/api/dashboard/threat-trends'),
        api.get('/api/dashboard/system-health'),
      ])
      setStats(sRes.data)
      setTrends(tRes.data)
      setHealth(hRes.data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadAll()
  }, [lastEvent, pollTick])

  if (loading || !stats) {
    return <div className="text-[12px] font-mono text-[#94A8C4]">Loading SOC telemetry...</div>
  }

  const k = stats.kpis

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight text-[#E6EEF8]">
            Security Command Center
          </h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            LIVE DATABASE TELEMETRY · MULTI-AGENT SOC OVERVIEW
          </p>
        </div>
        <button
          onClick={loadAll}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono bg-[#0E192B] hover:bg-[#132238] border border-[#1B2D47] text-[#94A8C4] rounded-[2px]"
        >
          <RefreshCw className="w-3 h-3" /> Refresh
        </button>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-8 gap-2.5">
        <KpiTile label="Security Events" value={k.total_security_events} accent="cyan" />
        <KpiTile label="Active Incidents" value={k.active_incidents} accent="blue" />
        <KpiTile label="Critical Threats" value={k.critical_threats} accent="red" />
        <KpiTile label="Phishing" value={k.phishing_detections} accent="amber" />
        <KpiTile label="Intrusion" value={k.intrusion_attempts} accent="amber" />
        <KpiTile label="Malware" value={k.malware_detections} accent="red" />
        <KpiTile label="Resolved" value={k.resolved_incidents} accent="green" />
        <KpiTile
          label="Containment"
          value={`${k.containment_progress_pct}%`}
          sublabel={`${k.pending_approvals} pending approval`}
          accent="green"
        />
      </div>

      {/* Primary Asymmetric Grid: 8 cols Event Activity + 4 cols Severity & Health */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel
          title="Security Event Activity (7-Day Telemetry)"
          subtitle="Persisted events grouped by detection vector"
          className="lg:col-span-8"
        >
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trends?.daily_events || []}>
                <CartesianGrid stroke="#1B2D47" strokeDasharray="3 3" />
                <XAxis dataKey="date" stroke="#5F7492" tick={{ fontSize: 11 }} />
                <YAxis stroke="#5F7492" tick={{ fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0A1220',
                    border: '1px solid #1B2D47',
                    fontSize: '12px',
                  }}
                />
                <Area type="monotone" dataKey="phishing" stackId="1" stroke="#F59E0B" fill="#F59E0B" fillOpacity={0.25} />
                <Area type="monotone" dataKey="intrusion" stackId="1" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.25} />
                <Area type="monotone" dataKey="malware" stackId="1" stroke="#EF4444" fill="#EF4444" fillOpacity={0.25} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </Panel>

        <div className="lg:col-span-4 space-y-3">
          <Panel title="Threat Severity Distribution">
            <div className="h-32">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.severity_distribution} layout="vertical">
                  <XAxis type="number" stroke="#5F7492" tick={{ fontSize: 10 }} allowDecimals={false} />
                  <YAxis type="category" dataKey="name" stroke="#94A8C4" tick={{ fontSize: 10 }} width={64} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0A1220',
                      border: '1px solid #1B2D47',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="value" radius={[0, 2, 2, 0]}>
                    {stats.severity_distribution.map((entry) => (
                      <Cell key={entry.key} fill={SEV_COLORS[entry.key] || '#22D3EE'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Panel>

          <Panel title="System & ML Engine Health">
            <div className="space-y-1.5 text-[11px] font-mono">
              <div className="flex justify-between">
                <span className="text-[#94A8C4]">Database</span>
                <span className="text-[#10B981]">{health?.database?.engine} ONLINE</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#94A8C4]">AI Provider</span>
                <span className="text-[#FBBF24] uppercase">{health?.ai_provider?.mode}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#94A8C4]">Phishing RF</span>
                <span className={health?.ml_models?.phishing_rf?.available ? 'text-[#10B981]' : 'text-[#F59E0B]'}>
                  {health?.ml_models?.phishing_rf?.available ? 'LOADED' : 'FALLBACK'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#94A8C4]">Intrusion IF</span>
                <span className={health?.ml_models?.intrusion_if?.available ? 'text-[#10B981]' : 'text-[#F59E0B]'}>
                  {health?.ml_models?.intrusion_if?.available ? 'LOADED' : 'FALLBACK'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#94A8C4]">Malware RF</span>
                <span className={health?.ml_models?.malware_rf?.available ? 'text-[#10B981]' : 'text-[#F59E0B]'}>
                  {health?.ml_models?.malware_rf?.available ? 'LOADED' : 'FALLBACK'}
                </span>
              </div>
            </div>
          </Panel>
        </div>
      </div>

      {/* Middle Row: Incident Timeline + Top Threat Indicators + Network Traffic Overview */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel
          title="Incident Response Timeline"
          right={
            <Link to="/investigations" className="text-[11px] font-mono text-[#22D3EE] inline-flex items-center gap-1">
              Workspace <ArrowUpRight className="w-3 h-3" />
            </Link>
          }
          className="lg:col-span-6"
        >
          <div className="overflow-x-auto">
            <table className="w-full text-[12px]">
              <thead>
                <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
                  <th className="pb-1.5">Code</th>
                  <th className="pb-1.5">Incident</th>
                  <th className="pb-1.5">Severity</th>
                  <th className="pb-1.5">Status</th>
                  <th className="pb-1.5 text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B2D47]/50">
                {stats.incident_timeline.map((inc) => (
                  <tr key={inc.incident_code} className="hover:bg-[#132238]/40">
                    <td className="py-1.5 font-mono text-[#22D3EE]">
                      <Link to={`/investigations?incident=${inc.incident_code}`}>{inc.incident_code}</Link>
                    </td>
                    <td className="py-1.5 pr-2 truncate max-w-[240px]">{inc.title}</td>
                    <td className="py-1.5"><SeverityBadge severity={inc.severity} /></td>
                    <td className="py-1.5"><StatusBadge status={inc.status} /></td>
                    <td className="py-1.5 text-right font-mono tabular-nums">{inc.risk_score}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel
          title="Top Threat Indicators"
          right={
            <Link to="/intelligence" className="text-[11px] font-mono text-[#22D3EE] inline-flex items-center gap-1">
              TI Hub <ArrowUpRight className="w-3 h-3" />
            </Link>
          }
          className="lg:col-span-6"
        >
          <div className="space-y-1.5">
            {stats.top_threat_indicators.map((ioc) => (
              <div
                key={ioc.id}
                className="px-2.5 py-1.5 bg-[#09111E] border border-[#1B2D47] flex items-center justify-between gap-2 text-[11px]"
              >
                <div className="min-w-0 flex items-center gap-2">
                  <span className="px-1 py-0.5 bg-[#132238] text-[#22D3EE] font-mono uppercase text-[10px]">
                    {ioc.indicator_type}
                  </span>
                  <span className="font-mono text-[#E6EEF8] truncate">{ioc.indicator_value}</span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <SourceProvenanceBadge source={ioc.source_type} />
                  <SeverityBadge severity={ioc.severity} />
                </div>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* Bottom Row: 7-Agent Status + Recent Analyst Activities */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel
          title="Multi-Agent Execution Status"
          right={
            <Link to="/agents" className="text-[11px] font-mono text-[#22D3EE] inline-flex items-center gap-1">
              DAG View <ArrowUpRight className="w-3 h-3" />
            </Link>
          }
          className="lg:col-span-7"
        >
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {stats.agent_execution_status.map((ag) => (
              <div key={ag.agent_name} className="p-2 bg-[#09111E] border border-[#1B2D47] text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-[#E6EEF8]">{ag.agent_role}</span>
                  <StatusBadge status={ag.status} />
                </div>
                <div className="mt-1 text-[#94A8C4] truncate">{ag.assigned_task}</div>
                <div className="mt-1 text-[10px] font-mono text-[#5F7492]">
                  {ag.duration_ms}ms · {formatShortTime(ag.last_activity)}
                </div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="Recent Analyst & System Activities" className="lg:col-span-5">
          <div className="space-y-1.5">
            {stats.recent_analyst_activities.map((act) => (
              <div key={act.id} className="flex items-center justify-between text-[11px] py-1 border-b border-[#1B2D47]/50">
                <div className="min-w-0">
                  <span className="font-mono text-[#22D3EE]">{act.actor}</span>{' '}
                  <span className="text-[#E6EEF8]">{act.action.replaceAll('_', ' ')}</span>{' '}
                  <span className="font-mono text-[#5F7492]">({act.resource})</span>
                </div>
                <span className="font-mono text-[10px] text-[#5F7492] shrink-0">
                  {formatShortTime(act.created_at)}
                </span>
              </div>
            ))}
          </div>
        </Panel>
      </div>
    </div>
  )
}
