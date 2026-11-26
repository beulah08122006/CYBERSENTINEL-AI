import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Search } from 'lucide-react'
import api from '../services/api'
import { Panel, SeverityBadge, StatusBadge } from '../components/SocPrimitives'

export default function AssetProtectionPage() {
  const [assets, setAssets] = useState([])
  const [q, setQ] = useState('')
  const [assetType, setAssetType] = useState('')
  const [criticality, setCriticality] = useState('')

  const loadAssets = async () => {
    const res = await api.get('/api/assets', {
      params: {
        ...(q ? { q } : {}),
        ...(assetType ? { asset_type: assetType } : {}),
        ...(criticality ? { criticality } : {}),
      },
    })
    setAssets(res.data.assets || [])
  }

  useEffect(() => {
    loadAssets()
  }, [assetType, criticality])

  return (
    <div className="space-y-3">
      <div>
        <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Asset Protection Center</h1>
        <p className="text-[11px] font-mono text-[#5F7492]">
          SERVERS, ENDPOINTS, ACCOUNTS & DATABASES · RISK SCORING & INCIDENT CORRELATION
        </p>
      </div>

      <Panel>
        <div className="flex flex-wrap gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-[#5F7492] absolute left-2.5 top-2" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadAssets()}
              placeholder="Search asset code, hostname, IP..."
              className="soc-input w-full pl-8 pr-2 py-1 text-[12px] font-mono"
            />
          </div>
          <select value={assetType} onChange={(e) => setAssetType(e.target.value)} className="soc-input px-2 py-1 text-[11px] font-mono">
            <option value="">All Asset Types</option>
            <option value="server">Server</option>
            <option value="endpoint">Endpoint</option>
            <option value="account">Account</option>
            <option value="database">Database</option>
            <option value="network_appliance">Network Appliance</option>
          </select>
          <select value={criticality} onChange={(e) => setCriticality(e.target.value)} className="soc-input px-2 py-1 text-[11px] font-mono">
            <option value="">All Criticality</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <button onClick={loadAssets} className="px-3 py-1 bg-[#2563EB] text-white text-[11px] font-mono uppercase rounded-[2px]">
            Search
          </button>
        </div>
      </Panel>

      <Panel title={`Protected Assets (${assets.length})`}>
        <div className="overflow-x-auto">
          <table className="w-full text-[12px]">
            <thead>
              <tr className="text-left text-[10px] font-mono uppercase text-[#5F7492] border-b border-[#1B2D47]">
                <th className="pb-1.5">Code</th>
                <th className="pb-1.5">Asset</th>
                <th className="pb-1.5">Type</th>
                <th className="pb-1.5">IP / Hostname</th>
                <th className="pb-1.5">Criticality</th>
                <th className="pb-1.5">Risk</th>
                <th className="pb-1.5">Status</th>
                <th className="pb-1.5">Related Incidents</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B2D47]/50">
              {assets.map((a) => (
                <tr key={a.asset_code} className="hover:bg-[#132238]/40">
                  <td className="py-2 font-mono text-[#22D3EE]">{a.asset_code}</td>
                  <td className="py-2">
                    <div className="font-medium text-[#E6EEF8]">{a.name}</div>
                    <div className="text-[10px] text-[#5F7492]">{a.owner} · {a.department}</div>
                  </td>
                  <td className="py-2 font-mono uppercase text-[11px]">{a.asset_type}</td>
                  <td className="py-2 font-mono text-[11px]">
                    <div>{a.ip_address}</div>
                    <div className="text-[10px] text-[#5F7492]">{a.hostname}</div>
                  </td>
                  <td className="py-2"><SeverityBadge severity={a.criticality} /></td>
                  <td className="py-2 font-mono tabular-nums text-[#FBBF24]">{a.risk_score}</td>
                  <td className="py-2"><StatusBadge status={a.status} /></td>
                  <td className="py-2">
                    <div className="flex flex-wrap gap-1">
                      {a.related_incidents.map((ri) => (
                        <Link
                          key={ri.incident_code}
                          to={`/investigations?incident=${ri.incident_code}`}
                          className="px-1.5 py-0.5 bg-[#132238] border border-[#2B4C78] text-[10px] font-mono text-[#22D3EE] rounded-[2px]"
                        >
                          {ri.incident_code}
                        </Link>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  )
}
