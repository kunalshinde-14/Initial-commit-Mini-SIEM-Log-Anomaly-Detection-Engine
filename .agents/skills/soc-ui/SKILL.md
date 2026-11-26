---
name: soc-ui
description: Styles the Mini-SIEM triage dashboard UI. Use when creating or updating HTML, CSS, or frontend JavaScript.
---
# SOC Triage Dashboard Style
- Single-file `index.html` using Tailwind CSS CDN + Chart.js CDN + vanilla JS (no build step), crisp on 1080p (`max-w-[1440px]`).
- Background: deep dark `#090d16` with subtle dotted grid pattern and `#111827` cards.
- Accents: neon green (`#22c55e`) for live sensor/normal/resolved states, fuchsia/pink (`#ec4899`) and crimson (`#ef4444`) for High/Critical alerts & simulation CTA, crisp white text.
- Command-Center Header: ambient glow behind `MINI-SIEM`, pulsing green `SENSOR LIVE` pill, live UTC digital clock, and glowing `⚡ Simulate Attack` button (`POST /simulate`).
- KPI Strip: top-border glow accents, monospace tabular numbers, and trend/intel subtitles.
- 3-Column Tactical Telemetry Row: Event & Alert Timeline area chart (50%), Attack Vector Donut chart (25%), and Top Threat Sources card with Abuse Score bars (25%).
- Alert Table & SOAR Drawer: MITRE ATT&CK tags (`T1110`, `T1110.004`, `T1190`, `T1083`), inline Abuse Score bars, slide-in fuchsia pulse animation for simulated alerts, plus SOAR response drawer with MITRE badge, 1-click `iptables` block rule copy box, persistent `localStorage` analyst notes, and True/False Positive buttons.
