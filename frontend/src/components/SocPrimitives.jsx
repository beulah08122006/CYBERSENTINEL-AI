import React from 'react'
import { SEVERITY_STYLES, STATUS_STYLES } from '../utils/formatters'

export function SeverityBadge({ severity = 'medium' }) {
  const key = String(severity).toLowerCase()
  const cls = SEVERITY_STYLES[key] || SEVERITY_STYLES.medium
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-wider border rounded-[2px] ${cls}`}
    >
      {key}
    </span>
  )
}

export function StatusBadge({ status = 'open' }) {
  const key = String(status).toLowerCase()
  const cls = STATUS_STYLES[key] || 'bg-[#132238] text-[#94A8C4] border-[#1B2D47]'
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono font-medium uppercase tracking-wider border rounded-[2px] ${cls}`}
    >
      {key.replaceAll('_', ' ')}
    </span>
  )
}

export function SourceProvenanceBadge({ source }) {
  const isReal = source === 'ml_model' || source === 'verified_external' || source === 'gemini'
  const cls = isReal
    ? 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/40'
    : 'bg-[#F59E0B]/15 text-[#FBBF24] border-[#F59E0B]/40'
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 text-[10px] font-mono uppercase tracking-wider border rounded-[2px] ${cls}`}
    >
      {String(source || 'unknown').replaceAll('_', ' ')}
    </span>
  )
}

export function Panel({ title, subtitle, right, children, className = '' }) {
  return (
    <div className={`soc-panel flex flex-col overflow-hidden ${className}`}>
      {(title || right) && (
        <div className="soc-panel-header px-3.5 py-2 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <h3 className="text-[12px] font-semibold uppercase tracking-wider text-[#E6EEF8] truncate">
              {title}
            </h3>
            {subtitle && <p className="text-[11px] text-[#5F7492] truncate">{subtitle}</p>}
          </div>
          {right && <div className="flex items-center gap-2 shrink-0">{right}</div>}
        </div>
      )}
      <div className="p-3.5 flex-1">{children}</div>
    </div>
  )
}

export function KpiTile({ label, value, sublabel, accent = 'cyan' }) {
  const barColor = {
    cyan: 'bg-[#22D3EE]',
    red: 'bg-[#EF4444]',
    amber: 'bg-[#F59E0B]',
    green: 'bg-[#10B981]',
    blue: 'bg-[#3B82F6]',
  }[accent] || 'bg-[#22D3EE]'

  return (
    <div className="soc-panel relative overflow-hidden px-3.5 py-2.5">
      <div className={`absolute top-0 left-0 w-full h-[2px] ${barColor}`} />
      <div className="text-[10px] font-mono uppercase tracking-wider text-[#94A8C4]">{label}</div>
      <div className="mt-1 text-xl font-semibold text-[#E6EEF8] tabular-nums">{value}</div>
      {sublabel && <div className="mt-0.5 text-[11px] text-[#5F7492] truncate">{sublabel}</div>}
    </div>
  )
}
