import React, { useEffect, useState } from 'react'
import { BarChart, Bar, XAxis, YAxis, Tooltip, PieChart, Pie, Cell, ResponsiveContainer } from 'recharts'
import { fetchStats, generateDemo } from '../utils/api'
import { AlertTriangle, Shield, Zap, Activity } from 'lucide-react'

const SEV_COLORS = { Critical: '#ff3355', High: '#ff8c00', Medium: '#ffd700', Low: '#00ff9d' }

export default function Dashboard({ onRefresh }) {
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [generating, setGenerating] = useState(false)

  const load = async () => {
    setLoading(true)
    try { setStats(await fetchStats()) } finally { setLoading(false) }
  }

  useEffect(() => { load() }, [])

  const handleDemo = async () => {
    setGenerating(true)
    await generateDemo()
    await load()
    onRefresh?.()
    setGenerating(false)
  }

  if (loading) return <div style={{ padding: 32, color: 'var(--text-dim)' }}>Loading stats...</div>

  const sevData   = Object.entries(stats?.severities || {}).map(([k, v]) => ({ name: k, value: v, color: SEV_COLORS[k] }))
  const threatData = Object.entries(stats?.threats || {}).map(([k, v]) => ({ name: k, count: v }))

  return (
    <div style={{ padding: 24 }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 24 }}>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700, color: 'var(--text)' }}>Security Dashboard</h1>
          <p style={{ color: 'var(--text-dim)', fontSize: 13, marginTop: 2 }}>Real-time threat overview</p>
        </div>
        <button
          onClick={handleDemo}
          disabled={generating}
          style={{
            padding: '8px 16px', borderRadius: 6, fontSize: 13, fontWeight: 600,
            background: generating ? 'var(--border)' : 'rgba(0,212,255,0.1)',
            color: generating ? 'var(--text-dim)' : 'var(--accent)',
            border: '1px solid rgba(0,212,255,0.3)',
            transition: 'all 0.15s'
          }}
        >
          {generating ? 'Generating...' : '⚡ Generate Demo Alerts'}
        </button>
      </div>

      {/* KPI Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, marginBottom: 24 }}>
        {[
          { label: 'Total Alerts',    value: stats?.total || 0,                   icon: Activity,      color: 'var(--accent)' },
          { label: 'Critical',        value: stats?.severities?.Critical || 0,    icon: AlertTriangle, color: 'var(--critical)' },
          { label: 'High',            value: stats?.severities?.High || 0,        icon: Zap,           color: 'var(--high)' },
          { label: 'Top Threat IPs',  value: stats?.top_ips?.length || 0,         icon: Shield,        color: 'var(--green)' },
        ].map(({ label, value, icon: Icon, color }) => (
          <div key={label} className="card" style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div style={{ width: 40, height: 40, borderRadius: 8, background: `${color}18`, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
              <Icon size={18} color={color} />
            </div>
            <div>
              <div style={{ fontSize: 24, fontWeight: 700, fontFamily: 'var(--font-mono)', color }}>{value}</div>
              <div style={{ fontSize: 11, color: 'var(--text-dim)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{label}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Charts row */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 20 }}>
        {/* Severity Pie */}
        <div className="card">
          <div style={{ fontWeight: 600, marginBottom: 16, color: 'var(--text)', fontSize: 13 }}>Alert Severity Distribution</div>
          {sevData.some(d => d.value > 0) ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
              <ResponsiveContainer width={160} height={160}>
                <PieChart>
                  <Pie data={sevData} cx="50%" cy="50%" innerRadius={45} outerRadius={70} dataKey="value" paddingAngle={2}>
                    {sevData.map((entry, i) => <Cell key={i} fill={entry.color} />)}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div style={{ flex: 1 }}>
                {sevData.map(({ name, value, color }) => (
                  <div key={name} style={{ display: 'flex', justifyContent: 'space-between', padding: '5px 0', borderBottom: '1px solid var(--border)' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                      <span style={{ width: 8, height: 8, borderRadius: '50%', background: color, display: 'inline-block' }} />
                      {name}
                    </span>
                    <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color }}>{value}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : <div style={{ color: 'var(--text-dim)', textAlign: 'center', padding: 32 }}>No alerts yet — generate demo data</div>}
        </div>

        {/* Threat Types Bar */}
        <div className="card">
          <div style={{ fontWeight: 600, marginBottom: 16, color: 'var(--text)', fontSize: 13 }}>Top Threat Types</div>
          {threatData.length > 0 ? (
            <ResponsiveContainer width="100%" height={180}>
              <BarChart data={threatData} layout="vertical" margin={{ left: 0, right: 20 }}>
                <XAxis type="number" tick={{ fill: 'var(--text-dim)', fontSize: 10 }} />
                <YAxis type="category" dataKey="name" tick={{ fill: 'var(--text-dim)', fontSize: 10 }} width={110} />
                <Tooltip contentStyle={{ background: 'var(--bg3)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 12 }} />
                <Bar dataKey="count" fill="var(--accent)" radius={[0, 3, 3, 0]} />
              </BarChart>
            </ResponsiveContainer>
          ) : <div style={{ color: 'var(--text-dim)', textAlign: 'center', padding: 32 }}>No data yet</div>}
        </div>
      </div>

      {/* Top IPs */}
      {stats?.top_ips?.length > 0 && (
        <div className="card">
          <div style={{ fontWeight: 600, marginBottom: 12, fontSize: 13 }}>🎯 Top Attacker IPs</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 8 }}>
            {stats.top_ips.map(({ ip, count }) => (
              <div key={ip} style={{ background: 'var(--bg3)', borderRadius: 6, padding: '8px 12px', border: '1px solid var(--border)' }}>
                <div style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--accent)', marginBottom: 2 }}>{ip}</div>
                <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>{count} alerts</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
