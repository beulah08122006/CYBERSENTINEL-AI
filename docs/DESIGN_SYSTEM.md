# CYBERSENTINEL AI — Enterprise SOC Design System

> Note on visual direction: No reference image file was attached to the initial prompt payload, so this design system implements an authentic Security Operations Center (SOC) command-center visual language modeled directly on Part 2 specifications—prioritizing high-density operational telemetry, crisp technical borders, restrained cyan/electric-blue accents, and strict elimination of generic AI SaaS tropes.

## 1. Visual Identity & Color Tokens

| Token | Hex | Role |
|---|---|---|
| `--bg-canvas` | `#070D18` | Primary midnight-navy SOC backdrop |
| `--bg-rail` | `#0A1220` | Left navigation rail & top command bar |
| `--bg-panel` | `#0E192B` | Dark steel-blue content panels |
| `--bg-panel-elevated` | `#132238` | Interactive hover rows, table headers, sub-panels |
| `--bg-input` | `#09111E` | Monospace form inputs, filter bars, console input |
| `--border-subtle` | `#1B2D47` | 1px technical panel borders |
| `--border-active` | `#2B4C78` | Focused inputs & active tab edges |
| `--accent-cyan` | `#22D3EE` | Primary operational highlight, active telemetry |
| `--accent-blue` | `#3B82F6` | Electric blue primary actions, graph edges |
| `--sev-critical` | `#EF4444` | Critical threats, containment alerts, blocked IOCs |
| `--sev-high` | `#F97316` | High-severity incidents & anomalies |
| `--sev-medium` | `#F59E0B` | Amber warnings, pending human approvals |
| `--sev-low` | `#38BDF8` | Informational / low-severity alerts |
| `--status-healthy` | `#10B981` | Healthy systems, verified clean, approved containment |
| `--text-primary` | `#E6EEF8` | Primary operational copy |
| `--text-secondary` | `#94A8C4` | Labels, table metadata |
| `--text-muted` | `#5F7492` | Timestamps, axis ticks, technical footnotes |

## 2. Typography

- **UI & Headings**: `Inter`, `IBM Plex Sans`, system sans-serif. Compact scale (`11px` uppercase tracked labels, `13px` dense table copy, `14px` body, `18px–20px` view titles).
- **Technical Data & Telemetry**: `IBM Plex Mono`, monospace (`12px` for IPs, SHA-256 hashes, incident IDs `INC-001`, timestamps, confidence percentages, SQL/JSON evidence).
- **Tabular Numerals**: `font-variant-numeric: tabular-nums` enforced on all KPIs, tables, and charts.

## 3. Structural & Anti-Generic Rules

1. **Sharp Technical Geometry**: `border-radius: 4px` (panels) and `2px` (badges/buttons) — zero oversized rounded cards (`rounded-3xl` banned).
2. **No Glassmorphism / Glow / Gradients**: Solid opaque dark steel-blue surfaces with crisp `1px solid #1B2D47` borders.
3. **Persistent Shell**:
   - **Left Sidebar (`240px`)**: Grouped into 4 operational domains (*Command & Telemetry*, *Detection Labs*, *Investigation & Response*, *Platform & Governance*) with collapse toggle and active role indicator.
   - **Top Command Bar (`48px`)**: Active environment badge (`DEMO MODE` / `LIVE`), live WebSocket heartbeat, pending approval counter pill, global incident quick-jump search, analyst profile, and quick toggle for the contextual Security Assistant drawer.
4. **Module-Specific Layouts** (never repeating identical card grids):
   - **Security Command Center**: Asymmetric 12-column SOC grid (compact KPI strip -> 2:1 event timeline + severity/health stack -> agent execution ribbon + top IOCs + containment progress + analyst feed).
   - **AI Agent Command Center**: Split top-bottom React Flow orchestration DAG + live agent telemetry inspector table & execution trace drawer.
   - **Detection Labs (Phishing / Intrusion / Malware)**: Two-column workbench (left: structured submission/sample selector; right: multi-tab forensic breakdown with feature-importance bars & ML vs fallback provenance badge).
   - **Threat Intelligence Hub**: Filterable IOC grid + side relationship graph & enrichment inspector.
   - **Investigation Workspace**: Three-pane analyst cockpit (incident selector -> attack sequence & chronological timeline -> evidence/notes & embedded incident assistant).
   - **Incident Response Center**: Approval queue master-detail layout with risk impact matrix, playbook steps, and RBAC-gated Approve/Reject/Investigate actions.
   - **Network Security Map**: Full-bleed React Flow topology canvas with floating layer controls and slide-over node/edge inspection panel.
   - **Security Assistant**: Structured SOC analyst console (left session history + incident context linker; center structured response blocks with evidence tables, severity pills, and action recommendations; zero ChatGPT bubbles or AI mascots).
