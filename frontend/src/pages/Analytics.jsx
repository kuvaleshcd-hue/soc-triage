import React, { useEffect, useState } from 'react'
import { fetchAlerts } from '../utils/api'
import { RadarChart, PolarGrid, PolarAngleAxis, Radar, ResponsiveContainer, LineChart, Line, XAxis, YAxis, Tooltip } from 'recharts'

const MITRE_TACTICS = [
  'Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
  'Credential Access', 'Lateral Movement', 'Command & Control', 'Exfiltration', 'Impact'
]

export default function Analytics({ refresh }) {
  const [alerts, setAlerts] = useState([])

  useEffect(() => {
    fetchAlerts(200).then(d => setAlerts(d.alerts || []))
  }, [refresh])

  // MITRE coverage
  const mitreCounts = {}
  MITRE_TACTICS.forEach(t => mitreCounts[t] = 0)
  alerts.forEach(a => { if (a.mitre_tactic && mitreCounts[a.mitre_tactic] !== undefined) mitreCounts[a.mitre_tactic]++ })
  const mitreData = MITRE_TACTICS.map(t => ({ tactic: t.replace(' & ', '/'), count: mitreCounts[t] || 0 }))

  // Timeline (by hour buckets)
  const timeline = {}
  alerts.forEach(a => {
    if (!a.timestamp) return
    const d = new Date(a.timestamp * 1000)
    const key = `${d.getHours()}:00`
    timeline[key] = (timeline[key] || 0) + 1
  })
  const timelineData = Object.entries(timeline).map(([t, v]) => ({ time: t, alerts: v }))

  // Confidence distribution
  const confBuckets = { '0-25': 0, '25-50': 0, '50-75': 0, '75-100': 0 }
  alerts.forEach(a => {
    const c = a.confidence || 0
    if (c < 25) confBuckets['0-25']++
    else if (c < 50) confBuckets['25-50']++
    else if (c < 75) confBuckets['50-75']++
    else confBuckets['75-100']++
  })

  return (
    <div style={{ padding: 24 }}>
      <div style={{ marginBottom: 20 }}>
        <h1 style={{ fontSize: 22, fontWeight: 700 }}>Analytics</h1>
        <p style={{ color: 'var(--text-dim)', fontSize: 13, marginTop: 2 }}>MITRE ATT&CK coverage + trend analysis</p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 16 }}>
        {/* MITRE Radar */}
        <div className="card">
          <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 16 }}>🛡️ MITRE ATT&CK Tactic Coverage</div>
          {alerts.length > 0 ? (
            <ResponsiveContainer width="100%" height={280}>
              <RadarChart data={mitreData}>
                <PolarGrid stroke="var(--border)" />
                <PolarAngleAxis dataKey="tactic" tick={{ fill: 'var(--text-dim)', fontSize: 9 }} />
                <Radar dataKey="count" stroke="var(--accent)" fill="var(--accent)" fillOpacity={0.15} />
              </RadarChart>
            </ResponsiveContainer>
          ) : <div style={{ color: 'var(--text-dim)', textAlign: 'center', padding: 80 }}>No data yet</div>}
        </div>

        {/* Alert Timeline */}
        <div className="card">
          <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 16 }}>📈 Alert Volume Timeline</div>
          {timelineData.length > 0 ? (
            <ResponsiveContainer width="100%" height={280}>
              <LineChart data={timelineData}>
                <XAxis dataKey="time" tick={{ fill: 'var(--text-dim)', fontSize: 10 }} />
                <YAxis tick={{ fill: 'var(--text-dim)', fontSize: 10 }} />
                <Tooltip contentStyle={{ background: 'var(--bg3)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 12 }} />
                <Line type="monotone" dataKey="alerts" stroke="var(--accent)" strokeWidth={2} dot={{ fill: 'var(--accent)', r: 3 }} />
              </LineChart>
            </ResponsiveContainer>
          ) : <div style={{ color: 'var(--text-dim)', textAlign: 'center', padding: 80 }}>No data yet</div>}
        </div>
      </div>

      {/* Confidence + Feedback stats */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 }}>
        <div className="card">
          <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 14 }}>🎯 Model Confidence Distribution</div>
          {Object.entries(confBuckets).map(([range, count]) => (
            <div key={range} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--text-dim)', minWidth: 60 }}>{range}%</span>
              <div style={{ flex: 1, height: 8, background: 'var(--bg3)', borderRadius: 4, overflow: 'hidden' }}>
                <div style={{
                  height: '100%', borderRadius: 4,
                  width: `${alerts.length ? (count / alerts.length) * 100 : 0}%`,
                  background: 'linear-gradient(90deg, var(--accent), var(--green))',
                  transition: 'width 0.3s'
                }} />
              </div>
              <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, minWidth: 24, color: 'var(--text)' }}>{count}</span>
            </div>
          ))}
        </div>

        <div className="card">
          <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 14 }}>📋 Analyst Feedback Summary</div>
          {(() => {
            const fb = { correct: 0, incorrect: 0, false_positive: 0, unreviewed: 0 }
            alerts.forEach(a => { fb[a.feedback || 'unreviewed']++ })
            return Object.entries(fb).map(([k, v]) => (
              <div key={k} style={{ display: 'flex', justifyContent: 'space-between', padding: '7px 0', borderBottom: '1px solid var(--border)' }}>
                <span style={{ fontSize: 13, textTransform: 'capitalize' }}>{k.replace('_', ' ')}</span>
                <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: k === 'correct' ? 'var(--green)' : k === 'incorrect' ? 'var(--red)' : k === 'false_positive' ? 'var(--yellow)' : 'var(--text-dim)' }}>{v}</span>
              </div>
            ))
          })()}
        </div>
      </div>
    </div>
  )
}
