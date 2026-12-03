import React, { useEffect, useState } from 'react'
import { Search, ShieldAlert, TrendingUp } from 'lucide-react'
import api from '../services/api'
import { Panel, SeverityBadge, SourceProvenanceBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function ThreatHuntingPage() {
  const [query, setQuery] = useState({ indicator: '', asset_query: '', severity: '', category: '', source_origin: '', hours_back: 168 })
  const [results, setResults] = useState(null)
  const [predictive, setPredictive] = useState(null)
  const [vulns, setVulns] = useState(null)
  const [loading, setLoading] = useState(false)

  const runHunt = async (e) => {
    e?.preventDefault()
    setLoading(true)
    try {
      const payload = Object.fromEntries(Object.entries(query).filter(([, v]) => v !== '' && v !== null))
      const res = await api.post('/api/hunting/query', payload)
      setResults(res.data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    runHunt()
    api.get('/api/analytics/predictive').then((r) => setPredictive(r.data)).catch(() => {})
    api.get('/api/vulnerabilities/prioritize').then((r) => setVulns(r.data)).catch(() => {})
  }, [])

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Threat Hunting &amp; Vulnerability Prioritization</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          MULTI-FACETED IOC &amp; ASSET HUNTING · PREDICTIVE ESTIMATES · CISA KEV INVENTORY MATCHING
        </p>
      </div>

      <Panel title="Threat Hunting Query Workbench">
        <form onSubmit={runHunt} className="grid grid-cols-1 md:grid-cols-6 gap-2 text-[11px] font-mono">
          <div className="relative md:col-span-2">
            <Search className="w-3.5 h-3.5 text-[#5F7492] absolute left-2.5 top-2" />
            <input
              value={query.indicator}
              onChange={(e) => setQuery({ ...query, indicator: e.target.value })}
              placeholder="IP, domain, hash, user, keyword..."
              className="soc-input w-full pl-8 pr-2 py-1.5"
            />
          </div>
          <input
            value={query.asset_query}
            onChange={(e) => setQuery({ ...query, asset_query: e.target.value })}
            placeholder="Asset code / host (e.g. AST-EP-104)"
            className="soc-input px-2.5 py-1.5"
          />
          <select value={query.severity} onChange={(e) => setQuery({ ...query, severity: e.target.value })} className="soc-input px-2 py-1.5">
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select value={query.source_origin} onChange={(e) => setQuery({ ...query, source_origin: e.target.value })} className="soc-input px-2 py-1.5">
            <option value="">All Origins</option>
            <option value="real">Real</option>
            <option value="imported">Imported</option>
            <option value="test">Test</option>
            <option value="demo">Demo</option>
          </select>
          <button
            type="submit"
            disabled={loading}
            className="px-3 py-1.5 bg-[#2563EB] hover:bg-[#1D4ED8] text-white uppercase rounded-[2px]"
          >
            {loading ? 'Hunting...' : 'Execute Hunt'}
          </button>
        </form>
      </Panel>

      {results && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
          <Panel title={`Matched Security Events (${results.matched_events?.length || 0})`} className="lg:col-span-7">
            <div className="overflow-x-auto max-h-[300px]">
              <table className="w-full text-[11px] font-mono">
                <thead>
                  <tr className="text-left text-[10px] uppercase text-[#5F7492] border-b border-[#1B2D47]">
                    <th className="pb-1.5">Event</th>
                    <th className="pb-1.5">Origin</th>
                    <th className="pb-1.5">Source IP</th>
                    <th className="pb-1.5">Severity</th>
                    <th className="pb-1.5">Title</th>
                    <th className="pb-1.5 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1B2D47]/50">
                  {results.matched_events.map((ev) => (
                    <tr key={ev.event_code}>
                      <td className="py-1.5 text-[#22D3EE]">{ev.event_code}</td>
                      <td className="py-1.5"><SourceProvenanceBadge source={ev.source_origin} /></td>
                      <td className="py-1.5">{ev.source_ip || '—'}</td>
                      <td className="py-1.5"><SeverityBadge severity={ev.severity} /></td>
                      <td className="py-1.5 font-sans truncate max-w-[210px]">{ev.title}</td>
                      <td className="py-1.5 text-right text-[#5F7492]">{formatUtc(ev.detected_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <Panel title="Predictive Threat Analytics (Estimates Only)" className="lg:col-span-5">
            {predictive && (
              <div className="space-y-2 text-[11px] font-mono">
                <div className="p-2 bg-[#F59E0B]/10 border border-[#F59E0B]/40 text-[#FBBF24] flex items-center gap-1.5">
                  <TrendingUp className="w-3.5 h-3.5 shrink-0" />
                  <span>{predictive.disclaimer}</span>
                </div>
                <div className="space-y-1">
                  {(predictive.trends || []).map((t) => (
                    <div key={t.category} className="flex justify-between p-2 bg-[#09111E] border border-[#1B2D47]">
                      <span className="uppercase text-[#22D3EE]">{t.category}</span>
                      <span>24h: {t.last_24h_count} vs prior: {t.prior_window_count} ({t.estimated_direction.toUpperCase()})</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Panel>
        </div>
      )}

      <Panel title="Asset-Grounded Vulnerability Prioritization (NVD + CISA KEV)">
        {vulns && (
          <div className="space-y-2">
            <div className="text-[11px] font-mono text-[#94A8C4] flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-[#22D3EE]" />
              {vulns.note}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-[11px] font-mono">
                <thead>
                  <tr className="text-left text-[10px] uppercase text-[#5F7492] border-b border-[#1B2D47]">
                    <th className="pb-1.5">Asset</th>
                    <th className="pb-1.5">OS Platform</th>
                    <th className="pb-1.5">CVE</th>
                    <th className="pb-1.5">CVSS</th>
                    <th className="pb-1.5">CISA KEV</th>
                    <th className="pb-1.5 text-right">Priority</th>
                    <th className="pb-1.5">Remediation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1B2D47]/50">
                  {(vulns.prioritized_vulnerabilities || []).map((v, idx) => (
                    <tr key={`${v.asset_code}-${v.cve_id}-${idx}`}>
                      <td className="py-1.5 text-[#22D3EE]">{v.asset_code} ({v.asset_criticality.toUpperCase()})</td>
                      <td className="py-1.5 text-[#94A8C4]">{v.os_platform}</td>
                      <td className="py-1.5 text-[#E6EEF8]">{v.cve_id} ({v.product})</td>
                      <td className="py-1.5">{v.cvss_score}</td>
                      <td className="py-1.5">
                        <span className={v.cisa_kev ? 'text-[#EF4444]' : 'text-[#94A8C4]'}>{v.cisa_kev ? 'YES (KEV)' : 'NO'}</span>
                      </td>
                      <td className="py-1.5 text-right text-[#FBBF24] font-bold">{v.priority_score}</td>
                      <td className="py-1.5 font-sans text-[#94A8C4] max-w-[260px] truncate" title={v.remediation}>{v.remediation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </Panel>
    </div>
  )
}
