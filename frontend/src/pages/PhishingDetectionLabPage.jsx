import React, { useState } from 'react'
import { Link } from 'react-router-dom'
import { MailWarning, Play } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../contexts/AuthContext'
import { Panel, SeverityBadge, SourceProvenanceBadge } from '../components/SocPrimitives'

const SAMPLE_PHISH = {
  sender: 'security-update@micr0soft-sso-verify.com',
  reply_to: 'credential-desk@external-drop.ru',
  recipient: 'finance-vp@corp.local',
  subject: 'URGENT: Immediate Password Reset & Wire Approval Required!',
  body: 'Your corporate SSO session is suspended. Verify your password immediately at http://micr0soft-sso-verify.com/login/oauth?confirm=1 to avoid invoice lock.',
  source_ip: '185.220.101.44',
}

export default function PhishingDetectionLabPage() {
  const { canAct } = useAuth()
  const [form, setForm] = useState(SAMPLE_PHISH)
  const [runAgents, setRunAgents] = useState(true)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')

  const handleAnalyze = async (e) => {
    e.preventDefault()
    setLoading(true)
    setError('')
    try {
      const res = await api.post('/api/phishing/analyze', { ...form, run_agents: runAgents })
      setResult(res.data)
    } catch (err) {
      setError(err?.response?.data?.detail || 'Phishing analysis failed')
    } finally {
      setLoading(false)
    }
  }

  const ml = result?.ml_analysis
  const wf = result?.workflow

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[16px] font-semibold text-[#E6EEF8]">Phishing Detection Lab</h1>
          <p className="text-[11px] font-mono text-[#5F7492]">
            EMAIL HEADER INSPECTION · URL EXTRACTION · RANDOM FOREST CLASSIFIER · MULTI-AGENT ESCALATION
          </p>
        </div>
        <button
          type="button"
          onClick={() => setForm(SAMPLE_PHISH)}
          className="px-2.5 py-1 text-[11px] font-mono bg-[#0E192B] border border-[#1B2D47] text-[#22D3EE] rounded-[2px]"
        >
          Load Spear-Phish Demo Sample
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
        <Panel title="Email Submission & Header Workbench" className="lg:col-span-5">
          <form onSubmit={handleAnalyze} className="space-y-2.5 text-[12px]">
            <div>
              <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">From (Sender)</label>
              <input
                value={form.sender}
                onChange={(e) => setForm({ ...form, sender: e.target.value })}
                className="soc-input w-full px-2.5 py-1.5 font-mono"
                required
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Reply-To Header</label>
              <input
                value={form.reply_to}
                onChange={(e) => setForm({ ...form, reply_to: e.target.value })}
                className="soc-input w-full px-2.5 py-1.5 font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Recipient</label>
                <input
                  value={form.recipient}
                  onChange={(e) => setForm({ ...form, recipient: e.target.value })}
                  className="soc-input w-full px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Origin IP</label>
                <input
                  value={form.source_ip}
                  onChange={(e) => setForm({ ...form, source_ip: e.target.value })}
                  className="soc-input w-full px-2.5 py-1.5 font-mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Subject</label>
              <input
                value={form.subject}
                onChange={(e) => setForm({ ...form, subject: e.target.value })}
                className="soc-input w-full px-2.5 py-1.5"
                required
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase text-[#94A8C4] mb-1">Email Body (Untrusted Data)</label>
              <textarea
                rows={5}
                value={form.body}
                onChange={(e) => setForm({ ...form, body: e.target.value })}
                className="soc-input w-full px-2.5 py-1.5 font-mono text-[11px]"
                required
              />
            </div>
            <label className="flex items-center gap-2 text-[11px] font-mono text-[#94A8C4]">
              <input
                type="checkbox"
                checked={runAgents}
                onChange={(e) => setRunAgents(e.target.checked)}
                className="accent-[#22D3EE]"
              />
              Trigger 7-Agent LangGraph Investigation & Incident Creation
            </label>
            {error && <div className="text-[11px] font-mono text-[#F87171]">{error}</div>}
            <button
              type="submit"
              disabled={!canAct || loading}
              className="w-full py-2 bg-[#2563EB] hover:bg-[#1D4ED8] disabled:opacity-50 text-white text-[12px] font-mono uppercase rounded-[2px] flex items-center justify-center gap-2"
            >
              <Play className="w-3.5 h-3.5" />
              {loading ? 'Analyzing & Orchestrating...' : 'Run Phishing ML & Agent Pipeline'}
            </button>
          </form>
        </Panel>

        <Panel title="Forensic Evidence & Random Forest Output" className="lg:col-span-7">
          {!result ? (
            <div className="h-64 flex flex-col items-center justify-center text-[#5F7492] font-mono text-[12px]">
              <MailWarning className="w-8 h-8 mb-2 text-[#22D3EE]/50" />
              Submit an email sample to inspect ML classification and specialist agent findings.
            </div>
          ) : (
            <div className="space-y-3 text-[12px]">
              <div className="grid grid-cols-4 gap-2">
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Verdict</div>
                  <div className={`text-[14px] font-mono font-bold uppercase ${ml.prediction === 'phishing' ? 'text-[#EF4444]' : 'text-[#10B981]'}`}>
                    {ml.prediction}
                  </div>
                </div>
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Probability</div>
                  <div className="text-[14px] font-mono font-bold tabular-nums text-[#E6EEF8]">
                    {(ml.probability * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Risk Score</div>
                  <div className="text-[14px] font-mono font-bold tabular-nums text-[#FBBF24]">
                    {ml.risk_score}/100
                  </div>
                </div>
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492]">Source</div>
                  <div className="mt-0.5"><SourceProvenanceBadge source={ml.prediction_source} /></div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492] mb-1">Header & Social Indicators</div>
                  <ul className="space-y-1 font-mono text-[11px] text-[#E6EEF8]">
                    <li>Domain Mismatch: <span className={ml.domain_mismatch ? 'text-[#EF4444]' : 'text-[#10B981]'}>{ml.domain_mismatch ? 'YES (HIGH RISK)' : 'NO'}</span></li>
                    <li>Keywords: {(ml.keyword_hits || []).join(', ') || 'None'}</li>
                    <li>Extracted URLs: {(ml.extracted_urls || []).join(', ') || 'None'}</li>
                  </ul>
                </div>

                <div className="p-2.5 bg-[#09111E] border border-[#1B2D47]">
                  <div className="text-[10px] font-mono uppercase text-[#5F7492] mb-1">Top Model Features</div>
                  <div className="space-y-1">
                    {Object.entries(ml.feature_importance || {}).slice(0, 5).map(([k, v]) => (
                      <div key={k} className="flex items-center gap-2 text-[11px] font-mono">
                        <span className="w-36 truncate text-[#94A8C4]">{k}</span>
                        <div className="flex-1 h-1.5 bg-[#132238]">
                          <div className="h-full bg-[#22D3EE]" style={{ width: `${Math.min(100, v * 300)}%` }} />
                        </div>
                        <span className="w-10 text-right tabular-nums">{v}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {wf?.incident && (
                <div className="p-3 bg-[#132238] border border-[#2B4C78] space-y-2">
                  <div className="flex items-center justify-between">
                    <div className="font-mono text-[12px] text-[#22D3EE]">
                      Created Incident {wf.incident.incident_code} · Risk {wf.incident.risk_score}/100
                    </div>
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={wf.incident.severity} />
                      <Link
                        to={`/investigations?incident=${wf.incident.incident_code}`}
                        className="px-2 py-0.5 bg-[#2563EB] text-white text-[11px] font-mono rounded-[2px]"
                      >
                        Open Investigation
                      </Link>
                    </div>
                  </div>
                  <div className="text-[11px] text-[#94A8C4]">
                    {wf.agent_traces?.length} specialist agents executed · {wf.recommended_actions?.length} human-gated response action(s) queued.
                  </div>
                </div>
              )}
            </div>
          )}
        </Panel>
      </div>
    </div>
  )
}
