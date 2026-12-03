import React, { useEffect, useState } from 'react'
import { RefreshCw, Search } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { Panel, SourceProvenanceBadge, StatusBadge } from '../components/SocPrimitives'
import { formatUtc } from '../utils/formatters'

export default function ProviderHealthPage() {
  const { canAct, isAdmin } = useAuth()
  const [providers, setProviders] = useState([])
  const [syncLogs, setSyncLogs] = useState([])
  const [lookupForm, setLookupForm] = useState({ indicator_value: '185.220.101.44', indicator_type: 'ip', query_external: false })
  const [lookupResult, setLookupResult] = useState(null)
  const [busy, setBusy] = useState('')

  const loadAll = async () => {
    const res = await api.get('/api/intelligence/providers')
    setProviders(res.data.providers || [])
    setSyncLogs(res.data.sync_logs || [])
  }

  useEffect(() => {
    loadAll().catch(() => {})
  }, [])

  const syncProvider = async (key) => {
    setBusy(key)
    try {
      await api.post(`/api/intelligence/providers/${key}/sync`)
      await loadAll()
    } finally {
      setBusy('')
    }
  }

  const toggleProvider = async (key) => {
    await api.post(`/api/intelligence/providers/${key}/toggle`)
    await loadAll()
  }

  const runLookup = async (e) => {
    e.preventDefault()
    setBusy('lookup')
    try {
      const res = await api.post('/api/intelligence/lookup', lookupForm)
      setLookupResult(res.data)
    } finally {
      setBusy('')
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Integration &amp; Provider Health</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            11 EXTERNAL THREAT INTEL CONNECTORS · BACKEND-ONLY SECRETS · RATE-LIMIT &amp; SYNC TELEMETRY
          </p>
        </div>
        <button onClick={loadAll} className="px-2.5 py-1 bg-[#0E192B] border border-[#1B2D47] text-[11px] font-mono text-[#94A8C4] rounded-[2px] inline-flex items-center gap-1">
          <RefreshCw className="w-3 h-3" /> Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title={`Configured Providers (${providers.length})`} className="lg:col-span-8">
          <div className="overflow-x-auto">
            <table className="w-full text-[11px] font-mono">
              <thead>
                <tr className="text-left text-[10px] uppercase text-[#5F7492] border-b border-[#1B2D47]">
                  <th className="pb-1.5">Provider</th>
                  <th className="pb-1.5">Type</th>
                  <th className="pb-1.5">Config</th>
                  <th className="pb-1.5">Health</th>
                  <th className="pb-1.5">Last Sync</th>
                  <th className="pb-1.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B2D47]/50">
                {providers.map((p) => (
                  <tr key={p.provider_key} className="hover:bg-[#132238]/40">
                    <td className="py-1.5">
                      <div className="text-[#22D3EE] font-semibold">{p.display_name}</div>
                      <div className="text-[10px] text-[#5F7492]">{p.rate_limit_note}</div>
                    </td>
                    <td className="py-1.5 uppercase">{p.provider_type}</td>
                    <td className="py-1.5">{p.is_configured ? 'READY' : 'KEY UNSET'}</td>
                    <td className="py-1.5">
                      <StatusBadge status={p.health_status === 'healthy' ? 'healthy' : p.health_status === 'ready' ? 'monitoring' : 'alerting'} />
                    </td>
                    <td className="py-1.5 text-[#94A8C4]">{formatUtc(p.last_sync_at)}</td>
                    <td className="py-1.5 text-right space-x-1">
                      {isAdmin && (
                        <button
                          onClick={() => toggleProvider(p.provider_key)}
                          className="px-1.5 py-0.5 bg-[#0E192B] border border-[#1B2D47] text-[10px] rounded-[2px]"
                        >
                          {p.is_enabled ? 'Disable' : 'Enable'}
                        </button>
                      )}
                      {canAct && (
                        <button
                          onClick={() => syncProvider(p.provider_key)}
                          disabled={busy === p.provider_key}
                          className="px-2 py-0.5 bg-[#132238] border border-[#2B4C78] text-[#22D3EE] text-[10px] rounded-[2px]"
                        >
                          {busy === p.provider_key ? '...' : 'Sync'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>

        <Panel title="Multi-Provider IOC Lookup" className="lg:col-span-4">
          <form onSubmit={runLookup} className="space-y-2 text-[11px] font-mono">
            <input
              value={lookupForm.indicator_value}
              onChange={(e) => setLookupForm({ ...lookupForm, indicator_value: e.target.value })}
              placeholder="IP, domain, URL, SHA-256"
              className="soc-input w-full px-2.5 py-1.5"
              required
            />
            <div className="flex items-center gap-2">
              <select
                value={lookupForm.indicator_type}
                onChange={(e) => setLookupForm({ ...lookupForm, indicator_type: e.target.value })}
                className="soc-input px-2 py-1.5"
              >
                <option value="ip">IP</option>
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="sha256">SHA-256</option>
              </select>
              <label className="inline-flex items-center gap-1 text-[#94A8C4]">
                <input
                  type="checkbox"
                  checked={lookupForm.query_external}
                  onChange={(e) => setLookupForm({ ...lookupForm, query_external: e.target.checked })}
                />
                Query External APIs
              </label>
            </div>
            <button
              type="submit"
              disabled={!canAct || busy === 'lookup'}
              className="w-full py-1.5 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white uppercase rounded-[2px] inline-flex items-center justify-center gap-1"
            >
              <Search className="w-3.5 h-3.5" /> {busy === 'lookup' ? 'Correlating...' : 'Lookup IOC'}
            </button>
          </form>

          {lookupResult && (
            <div className="mt-3 p-2.5 bg-[#09111E] border border-[#1B2D47] space-y-1.5 text-[11px] font-mono">
              <div className="flex justify-between">
                <span className="text-[#22D3EE]">{lookupResult.verdict}</span>
                <SourceProvenanceBadge source={lookupResult.primary_source_type} />
              </div>
              <div className="text-[#94A8C4]">Confidence: {lookupResult.confidence_category}</div>
              {lookupResult.unavailable_providers?.length > 0 && (
                <div className="text-[10px] text-[#FBBF24]">
                  Unavailable: {lookupResult.unavailable_providers.join(', ')}
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>

      <Panel title="Recent Provider Synchronization Logs">
        <div className="overflow-x-auto max-h-[220px]">
          <table className="w-full text-[11px] font-mono">
            <thead>
              <tr className="text-left text-[10px] uppercase text-[#5F7492] border-b border-[#1B2D47]">
                <th className="pb-1.5">Provider</th>
                <th className="pb-1.5">Status</th>
                <th className="pb-1.5 text-right">Fetched / Upserted</th>
                <th className="pb-1.5">Error / Note</th>
                <th className="pb-1.5 text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B2D47]/50">
              {syncLogs.map((lg) => (
                <tr key={lg.id}>
                  <td className="py-1.5 text-[#22D3EE]">{lg.provider_key}</td>
                  <td className="py-1.5"><StatusBadge status={lg.status === 'success' ? 'completed' : 'failed'} /></td>
                  <td className="py-1.5 text-right">{lg.records_fetched} / {lg.records_upserted}</td>
                  <td className="py-1.5 text-[#94A8C4] truncate max-w-[300px]">{lg.error_message || '—'}</td>
                  <td className="py-1.5 text-right text-[#5F7492]">{formatUtc(lg.synced_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}
