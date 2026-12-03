import React, { useEffect, useState } from 'react'
import { Database, RefreshCw, Upload } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { Panel, StatusBadge } from '../components/SocPrimitives'

export default function DatasetModelRegistryPage() {
  const { canAct } = useAuth()
  const [datasets, setDatasets] = useState([])
  const [models, setModels] = useState([])
  const [file, setFile] = useState(null)
  const [uploadForm, setUploadForm] = useState({
    dataset_code: 'DS-PHISH-CUSTOM',
    name: 'Custom Phishing Corpus',
    domain: 'phishing',
    source_name: 'Analyst Upload',
    license_info: 'Authorized Internal',
    version_tag: '1.1.0',
    split_strategy: 'stratified_holdout',
  })
  const [msg, setMsg] = useState('')
  const [busyKey, setBusyKey] = useState('')

  const loadAll = async () => {
    const [dRes, mRes] = await Promise.all([api.get('/api/datasets'), api.get('/api/models')])
    setDatasets(dRes.data.datasets || [])
    setModels(mRes.data.models || [])
  }

  useEffect(() => {
    loadAll().catch(() => {})
  }, [])

  const handleIngest = async (e) => {
    e.preventDefault()
    if (!file) return
    setBusyKey('upload')
    setMsg('')
    try {
      const fd = new FormData()
      fd.append('file', file)
      Object.entries(uploadForm).forEach(([k, v]) => fd.append(k, v))
      const res = await api.post('/api/datasets/ingest', fd)
      setMsg(
        `Ingested ${res.data.dataset_code}@${res.data.version_tag}: ${res.data.record_count} unique rows ` +
          `(${res.data.duplicate_count} duplicates removed, ${res.data.missing_values_count} missing values imputed).`
      )
      await loadAll()
    } catch (err) {
      setMsg(err?.response?.data?.detail?.errors?.join('; ') || err?.response?.data?.detail || 'Ingestion failed')
    } finally {
      setBusyKey('')
    }
  }

  const handleRetrain = async (modelKey) => {
    setBusyKey(modelKey)
    setMsg('')
    try {
      const res = await api.post(`/api/models/${modelKey}/retrain`)
      setMsg(
        `Retrained ${modelKey} in ${res.data.duration_ms}ms — Held-out F1=${res.data.metrics.f1_score}, ROC-AUC=${res.data.metrics.roc_auc}`
      )
      await loadAll()
    } catch (err) {
      setMsg(err?.response?.data?.detail || `Retrain failed for ${modelKey}`)
    } finally {
      setBusyKey('')
    }
  }

  const handleCheckDrift = async (modelKey) => {
    setBusyKey(`drift-${modelKey}`)
    try {
      const res = await api.post(`/api/models/${modelKey}/check-drift`)
      setMsg(
        `Drift check (${modelKey}): max_z=${res.data.max_feature_z_score}, age=${res.data.age_days}d, requires_retraining=${res.data.requires_retraining}`
      )
      await loadAll()
    } finally {
      setBusyKey('')
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Dataset Management &amp; Model Registry</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            DATA QUALITY AUDITING · LINEAGE &amp; VERSIONING · HELD-OUT ML EVALUATION · DRIFT GOVERNANCE
          </p>
        </div>
        <button
          onClick={loadAll}
          className="px-2.5 py-1 bg-[#0E192B] border border-[#1B2D47] text-[11px] font-mono text-[#94A8C4] rounded-[2px] inline-flex items-center gap-1"
        >
          <RefreshCw className="w-3 h-3" /> Refresh
        </button>
      </div>

      {msg && (
        <div className="p-2.5 bg-[#132238] border border-[#22D3EE]/50 text-[11px] font-mono text-[#22D3EE]">
          {msg}
        </div>
      )}

      <Panel title={`Registered Datasets (${datasets.length})`}>
        <div className="overflow-x-auto">
          <table className="w-full text-[11px] font-mono">
            <thead>
              <tr className="text-left text-[10px] uppercase text-[#5F7492] border-b border-[#1B2D47]">
                <th className="pb-1.5">Dataset</th>
                <th className="pb-1.5">Domain</th>
                <th className="pb-1.5">Source &amp; License</th>
                <th className="pb-1.5">Version</th>
                <th className="pb-1.5 text-right">Records</th>
                <th className="pb-1.5 text-right">Missing / Dups</th>
                <th className="pb-1.5">Quality</th>
                <th className="pb-1.5">Models</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B2D47]/50">
              {datasets.map((d) => {
                const lv = d.latest_version || {}
                return (
                  <tr key={d.dataset_code} className="hover:bg-[#132238]/40">
                    <td className="py-2">
                      <div className="text-[#22D3EE] font-semibold">{d.dataset_code}</div>
                      <div className="text-[#E6EEF8] font-sans">{d.name}</div>
                    </td>
                    <td className="py-2 uppercase">{d.domain}</td>
                    <td className="py-2">
                      <div className="text-[#E6EEF8]">{d.source_name}</div>
                      <div className="text-[10px] text-[#5F7492]">{d.license_info}</div>
                    </td>
                    <td className="py-2">{d.current_version}</td>
                    <td className="py-2 text-right tabular-nums">
                      {lv.record_count ?? '—'}
                      <div className="text-[10px] text-[#5F7492]">
                        {lv.train_count}/{lv.test_count} split
                      </div>
                    </td>
                    <td className="py-2 text-right tabular-nums">
                      {lv.missing_values_count ?? 0} / {lv.duplicate_count ?? 0}
                    </td>
                    <td className="py-2">
                      <StatusBadge status={lv.quality_status === 'passed' ? 'healthy' : lv.quality_status === 'warnings' ? 'monitoring' : 'failed'} />
                    </td>
                    <td className="py-2 text-[#94A8C4]">{(d.associated_models || []).join(', ') || '—'}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="ML Model Registry & Held-Out Evaluations" className="lg:col-span-8">
          <div className="space-y-3">
            {models.map((m) => {
              const ev = m.evaluation || {}
              return (
                <div key={m.model_key} className="p-3 bg-[#09111E] border border-[#1B2D47] space-y-2 text-[11px] font-mono">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="text-[#22D3EE] font-bold text-[12px]">{m.display_name}</span>{' '}
                      <span className="text-[#5F7492]">({m.algorithm} · v{m.current_version})</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge status={m.status === 'active' ? 'healthy' : 'alerting'} />
                      {canAct && (
                        <>
                          <button
                            onClick={() => handleCheckDrift(m.model_key)}
                            disabled={Boolean(busyKey)}
                            className="px-2 py-0.5 bg-[#0E192B] border border-[#1B2D47] text-[#94A8C4] hover:text-[#22D3EE] rounded-[2px]"
                          >
                            Check Drift
                          </button>
                          <button
                            onClick={() => handleRetrain(m.model_key)}
                            disabled={Boolean(busyKey)}
                            className="px-2 py-0.5 bg-[#2563EB] hover:bg-[#1D4ED8] text-white rounded-[2px]"
                          >
                            {busyKey === m.model_key ? 'Training...' : 'Retrain'}
                          </button>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-3 sm:grid-cols-6 gap-2 pt-1 border-t border-[#1B2D47]">
                    <div>Accuracy: <span className="text-[#E6EEF8]">{ev.accuracy ?? '—'}</span></div>
                    <div>Precision: <span className="text-[#E6EEF8]">{ev.precision ?? '—'}</span></div>
                    <div>Recall: <span className="text-[#E6EEF8]">{ev.recall ?? '—'}</span></div>
                    <div>F1: <span className="text-[#10B981]">{ev.f1_score ?? '—'}</span></div>
                    <div>ROC-AUC: <span className="text-[#22D3EE]">{ev.roc_auc ?? '—'}</span></div>
                    <div>FPR/FNR: <span className="text-[#FBBF24]">{ev.false_positive_rate ?? '—'}/{ev.false_negative_rate ?? '—'}</span></div>
                  </div>

                  {m.algorithm_comparison && Object.keys(m.algorithm_comparison).length > 0 && (
                    <div className="text-[10px] text-[#94A8C4] pt-1">
                      Comparison:{' '}
                      {Object.entries(m.algorithm_comparison)
                        .map(([alg, vals]) => `${alg} (F1=${vals.f1_score}, AUC=${vals.roc_auc})`)
                        .join(' · ')}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        </Panel>

        <Panel title="Ingest Validated CSV Dataset" className="lg:col-span-4">
          {canAct ? (
            <form onSubmit={handleIngest} className="space-y-2 text-[11px] font-mono">
              <input
                type="file"
                accept=".csv"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
                className="soc-input w-full px-2 py-1.5"
                required
              />
              <input
                value={uploadForm.dataset_code}
                onChange={(e) => setUploadForm({ ...uploadForm, dataset_code: e.target.value })}
                placeholder="Dataset Code"
                className="soc-input w-full px-2.5 py-1.5"
                required
              />
              <input
                value={uploadForm.name}
                onChange={(e) => setUploadForm({ ...uploadForm, name: e.target.value })}
                placeholder="Dataset Name"
                className="soc-input w-full px-2.5 py-1.5"
                required
              />
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={uploadForm.domain}
                  onChange={(e) => setUploadForm({ ...uploadForm, domain: e.target.value })}
                  className="soc-input px-2 py-1.5"
                >
                  <option value="phishing">Phishing</option>
                  <option value="intrusion">Intrusion</option>
                  <option value="malware">Malware</option>
                </select>
                <input
                  value={uploadForm.version_tag}
                  onChange={(e) => setUploadForm({ ...uploadForm, version_tag: e.target.value })}
                  placeholder="Version"
                  className="soc-input px-2 py-1.5"
                />
              </div>
              <select
                value={uploadForm.split_strategy}
                onChange={(e) => setUploadForm({ ...uploadForm, split_strategy: e.target.value })}
                className="soc-input w-full px-2 py-1.5"
              >
                <option value="stratified_holdout">Stratified Holdout</option>
                <option value="time_aware">Time-Aware Split</option>
                <option value="group_aware">Group-Aware Split</option>
              </select>
              <button
                type="submit"
                disabled={busyKey === 'upload' || !file}
                className="w-full py-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white uppercase rounded-[2px] inline-flex items-center justify-center gap-1.5"
              >
                <Upload className="w-3.5 h-3.5" />
                {busyKey === 'upload' ? 'Validating & Cleaning...' : 'Ingest & Validate CSV'}
              </button>
              <div className="text-[10px] text-[#5F7492] flex items-center gap-1">
                <Database className="w-3 h-3" /> Deduplicates rows, imputes missing values &amp; verifies schema.
              </div>
            </form>
          ) : (
            <div className="text-[11px] font-mono text-[#5F7492]">Viewer role is read-only for dataset ingestion.</div>
          )}
        </Panel>
      </div>
    </div>
  )
}
