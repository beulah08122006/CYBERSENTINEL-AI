export const SEVERITY_STYLES = {
  critical: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/40',
  high: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/40',
  medium: 'bg-[#F59E0B]/15 text-[#FBBF24] border-[#F59E0B]/40',
  low: 'bg-[#38BDF8]/15 text-[#38BDF8] border-[#38BDF8]/40',
}

export const STATUS_STYLES = {
  open: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/40',
  investigating: 'bg-[#3B82F6]/15 text-[#60A5FA] border-[#3B82F6]/40',
  contained: 'bg-[#F59E0B]/15 text-[#FBBF24] border-[#F59E0B]/40',
  resolved: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/40',
  reopened: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/40',
  completed: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/40',
  running: 'bg-[#22D3EE]/15 text-[#22D3EE] border-[#22D3EE]/40',
  failed: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/40',
  pending_approval: 'bg-[#F59E0B]/15 text-[#FBBF24] border-[#F59E0B]/40',
  approved: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/40',
  rejected: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/40',
  needs_investigation: 'bg-[#38BDF8]/15 text-[#38BDF8] border-[#38BDF8]/40',
  escalated: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/40',
  healthy: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/40',
  monitoring: 'bg-[#38BDF8]/15 text-[#38BDF8] border-[#38BDF8]/40',
  alerting: 'bg-[#F97316]/15 text-[#FB923C] border-[#F97316]/40',
  at_risk: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/40',
}

export function formatUtc(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

export function formatShortTime(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().slice(11, 19)
}
