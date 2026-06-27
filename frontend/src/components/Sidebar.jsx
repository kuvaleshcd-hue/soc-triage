import React from 'react'
import { Shield, Activity, List, AlertTriangle, Settings, Zap } from 'lucide-react'

const nav = [
  { id: 'dashboard', icon: Activity,      label: 'Dashboard' },
  { id: 'triage',    icon: Zap,           label: 'Triage Alert' },
  { id: 'alerts',    icon: List,          label: 'Alert Feed' },
  { id: 'analytics', icon: AlertTriangle, label: 'Analytics' },
]

export default function Sidebar({ active, onNav }) {
  return (
    <aside style={{
      width: 220, minHeight: '100vh',
      background: 'var(--bg2)',
      borderRight: '1px solid var(--border)',
      display: 'flex', flexDirection: 'column',
      position: 'fixed', left: 0, top: 0, bottom: 0, zIndex: 100
    }}>
      {/* Logo */}
      <div style={{ padding: '20px 16px 16px', borderBottom: '1px solid var(--border)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <Shield size={22} color="var(--accent)" />
          <div>
            <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, fontSize: 14, color: 'var(--accent)' }}>SOC TRIAGE</div>
            <div style={{ fontSize: 10, color: 'var(--text-dim)', letterSpacing: '0.1em' }}>AI-POWERED v2.0</div>
          </div>
        </div>
      </div>

      {/* Nav */}
      <nav style={{ padding: '12px 8px', flex: 1 }}>
        {nav.map(({ id, icon: Icon, label }) => (
          <button
            key={id}
            onClick={() => onNav(id)}
            style={{
              width: '100%', display: 'flex', alignItems: 'center', gap: 10,
              padding: '10px 12px', borderRadius: 6, marginBottom: 2,
              background: active === id ? 'rgba(0,212,255,0.1)' : 'transparent',
              color: active === id ? 'var(--accent)' : 'var(--text-dim)',
              border: active === id ? '1px solid rgba(0,212,255,0.2)' : '1px solid transparent',
              fontSize: 13, fontWeight: active === id ? 600 : 400,
              transition: 'all 0.15s',
              cursor: 'pointer'
            }}
          >
            <Icon size={16} />
            {label}
          </button>
        ))}
      </nav>

      {/* Status */}
      <div style={{ padding: '12px 16px', borderTop: '1px solid var(--border)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 11, color: 'var(--text-dim)' }}>
          <div className="pulse-dot" />
          <span>System Online</span>
        </div>
      </div>
    </aside>
  )
}
