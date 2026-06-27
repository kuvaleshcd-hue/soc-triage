import React, { useState } from 'react'
import { streamTriage } from '../utils/api'
import { Zap, Shield, MapPin, Globe, AlertTriangle } from 'lucide-react'

const DEFAULTS = {
  src_ip: '185.220.101.47', dst_ip: '10.0.0.5',
  dst_port: 22, src_port: 54321, protocol: 'TCP',
  packet_count: 847, bytes_sent: 12000, bytes_recv: 3000,
  duration: 45, unique_ports: 1, payload_entropy: 3.2,
  alert_source: 'Suricata',
  raw_message: 'Multiple SSH authentication failures from remote host',
  use_llm: true
}

function SevBadge({ s }) {
  return <span className={`badge badge-${s?.toLowerCase()}`}>{s}</span>
}

function Field({ label, value, mono }) {
  return (
    <div>
      <div style={{ fontSize: 10, color: 'var(--text-mute)', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 2 }}>{label}</div>
      <div style={{ fontSize: 13, color: 'var(--text)', fontFamily: mono ? 'var(--font-mono)' : undefined }}>{value || '—'}</div>
    </div>
  )
}

export default function TriagePage({ onAlertCreated }) {
  const [form, setForm] = useState(DEFAULTS)
  const [loading, setLoading] = useState(false)
  const [meta, setMeta] = useState(null)
  const [llmText, setLlmText] = useState('')
  const [done, setDone] = useState(false)

  const set = (k, v) => setForm(f => ({ ...f, [k]: v }))

  const handleSubmit = () => {
    setLoading(true); setMeta(null); setLlmText(''); setDone(false)
    streamTriage(
      form,
      (m) => setMeta(m),
      (t) => setLlmText(p => p + t),
      () => { setLoading(false); setDone(true); onAlertCreated?.() },
      (e) => { setLoading(false); console.error(e) }
    )
  }

  const inp = (k, type = 'text') => ({
    value: form[k],
    onChange: e => set(k, type === 'number' ? Number(e.target.value) : e.target.value),
    style: {
      width: '100%', padding: '7px 10px', borderRadius: 5,
      background: 'var(--bg3)', border: '1px solid var(--border)',
      color: 'var(--text)', fontSize: 13, fontFamily: type === 'number' ? 'var(--font-mono)' : undefined
    }
  })

  return (
    <div style={{ padding: 24, maxWidth: 1100 }}>
      <div style={{ marginBottom: 20 }}>
        <h1 style={{ fontSize: 22, fontWeight: 700 }}>⚡ Triage Alert</h1>
        <p style={{ color: 'var(--text-dim)', fontSize: 13, marginTop: 2 }}>Submit an alert for AI-powered analysis</p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '420px 1fr', gap: 20 }}>
        {/* Form */}
        <div className="card" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ fontWeight: 600, fontSize: 13, color: 'var(--accent)', marginBottom: 4 }}>Alert Parameters</div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            {[['src_ip','Source IP'],['dst_ip','Dest IP']].map(([k,l]) => (
              <div key={k}><label style={lbl}>{l}</label><input {...inp(k)} /></div>
            ))}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
            {[['dst_port','Dst Port','number'],['src_port','Src Port','number'],['unique_ports','Uniq Ports','number']].map(([k,l,t]) => (
              <div key={k}><label style={lbl}>{l}</label><input type={t||'text'} {...inp(k,t)} /></div>
            ))}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label style={lbl}>Protocol</label>
              <select value={form.protocol} onChange={e => set('protocol', e.target.value)} style={{ ...inp('protocol').style }}>
                {['TCP','UDP','ICMP'].map(p => <option key={p}>{p}</option>)}
              </select>
            </div>
            <div><label style={lbl}>Alert Source</label>
              <select value={form.alert_source} onChange={e => set('alert_source', e.target.value)} style={{ ...inp('alert_source').style }}>
                {['Suricata','Snort','Zeek','Windows Event','Custom'].map(s => <option key={s}>{s}</option>)}
              </select>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
            {[['packet_count','Packets','number'],['bytes_sent','Bytes Sent','number'],['duration','Duration (s)','number']].map(([k,l,t]) => (
              <div key={k}><label style={lbl}>{l}</label><input type="number" {...inp(k,'number')} /></div>
            ))}
          </div>

          <div>
            <label style={lbl}>Raw Message / Signature</label>
            <textarea {...inp('raw_message')} rows={2} style={{ ...inp('raw_message').style, resize: 'vertical' }} />
          </div>

          <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontSize: 13 }}>
            <input type="checkbox" checked={form.use_llm} onChange={e => set('use_llm', e.target.checked)} />
            <span style={{ color: 'var(--text-dim)' }}>Enable Claude AI Analysis</span>
          </label>

          <button
            onClick={handleSubmit}
            disabled={loading}
            style={{
              padding: '10px', borderRadius: 6, fontWeight: 700, fontSize: 14,
              background: loading ? 'var(--border)' : 'linear-gradient(135deg, #00d4ff22, #00d4ff11)',
              color: loading ? 'var(--text-dim)' : 'var(--accent)',
              border: `1px solid ${loading ? 'var(--border)' : 'var(--accent)'}`,
              transition: 'all 0.15s'
            }}
          >
            {loading ? '🔄 Analyzing...' : '⚡ Run Triage'}
          </button>
        </div>

        {/* Results */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {meta && (
            <div className="card">
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 14, color: 'var(--accent)' }}>🤖 ML Detection Result</div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12, marginBottom: 16 }}>
                <div style={{ background: 'var(--bg3)', borderRadius: 6, padding: 12, borderLeft: `3px solid var(--${meta.severity?.toLowerCase()})` }}>
                  <div style={{ fontSize: 10, color: 'var(--text-dim)', marginBottom: 4 }}>THREAT TYPE</div>
                  <div style={{ fontWeight: 700, fontSize: 16 }}>{meta.threat_type}</div>
                </div>
                <div style={{ background: 'var(--bg3)', borderRadius: 6, padding: 12 }}>
                  <div style={{ fontSize: 10, color: 'var(--text-dim)', marginBottom: 4 }}>SEVERITY</div>
                  <SevBadge s={meta.severity} />
                </div>
                <div style={{ background: 'var(--bg3)', borderRadius: 6, padding: 12 }}>
                  <div style={{ fontSize: 10, color: 'var(--text-dim)', marginBottom: 4 }}>CONFIDENCE</div>
                  <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, color: 'var(--green)', fontSize: 18 }}>{meta.confidence}%</div>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 14 }}>
                <Field label="MITRE Tactic"    value={meta.mitre_tactic} />
                <Field label="MITRE Technique" value={meta.mitre_technique} mono />
                <Field label="Rule Triggered"  value={meta.rule_triggered || 'ML Only'} />
                <Field label="Anomaly Score"   value={meta.anomaly_score} mono />
                <Field label="IP Freq (1h)"    value={`${meta.ip_frequency_1h} hits`} mono />
                <Field label="Alert ID"        value={meta.alert_id} mono />
              </div>

              {/* Enrichment */}
              {meta.enrichment?.geo?.country !== 'Unknown' && (
                <div style={{ background: 'var(--bg3)', borderRadius: 6, padding: 10, border: '1px solid var(--border)' }}>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)', marginBottom: 8, display: 'flex', alignItems: 'center', gap: 4 }}>
                    <MapPin size={12} /> GEO INTELLIGENCE
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3,1fr)', gap: 8 }}>
                    <Field label="Location" value={`${meta.enrichment.geo.city}, ${meta.enrichment.geo.country}`} />
                    <Field label="ISP"      value={meta.enrichment.geo.isp} />
                    <Field label="Coords"   value={`${meta.enrichment.geo.lat}, ${meta.enrichment.geo.lon}`} mono />
                  </div>
                </div>
              )}

              {meta.enrichment?.virustotal?.available && (
                <div style={{ marginTop: 8, background: 'rgba(255,51,85,0.05)', borderRadius: 6, padding: 10, border: '1px solid rgba(255,51,85,0.15)' }}>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)', marginBottom: 6 }}>🔬 VIRUSTOTAL</div>
                  <div style={{ display: 'flex', gap: 16, fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                    <span style={{ color: 'var(--critical)' }}>Malicious: {meta.enrichment.virustotal.malicious}</span>
                    <span style={{ color: 'var(--yellow)' }}>Suspicious: {meta.enrichment.virustotal.suspicious}</span>
                    <span style={{ color: 'var(--green)' }}>Harmless: {meta.enrichment.virustotal.harmless}</span>
                  </div>
                </div>
              )}

              {meta.enrichment?.abuseipdb?.available && (
                <div style={{ marginTop: 8, background: 'rgba(255,140,0,0.05)', borderRadius: 6, padding: 10, border: '1px solid rgba(255,140,0,0.15)' }}>
                  <div style={{ fontSize: 11, color: 'var(--text-dim)', marginBottom: 6 }}>🛡️ ABUSEIPDB</div>
                  <div style={{ display: 'flex', gap: 16, fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                    <span style={{ color: 'var(--high)' }}>Abuse Score: {meta.enrichment.abuseipdb.abuse_score}%</span>
                    <span style={{ color: 'var(--text-dim)' }}>Reports: {meta.enrichment.abuseipdb.total_reports}</span>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* LLM Stream */}
          {(llmText || loading) && (
            <div className="card">
              <div style={{ fontWeight: 600, fontSize: 13, marginBottom: 12, color: 'var(--accent)', display: 'flex', alignItems: 'center', gap: 8 }}>
                <Shield size={14} />
                Claude AI Triage Report
                {loading && !done && <span className="blink" style={{ color: 'var(--green)', marginLeft: 4 }}>▋</span>}
                {done && <span style={{ fontSize: 11, color: 'var(--green)', marginLeft: 'auto' }}>✓ Complete</span>}
              </div>
              <div style={{
                whiteSpace: 'pre-wrap', lineHeight: 1.7, fontSize: 13,
                color: 'var(--text)', fontFamily: 'var(--font-mono)',
                maxHeight: 400, overflowY: 'auto',
                padding: 12, background: 'var(--bg3)', borderRadius: 6,
                border: '1px solid var(--border)'
              }}>
                {llmText}
                {loading && !done && <span className="blink">▋</span>}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

const lbl = { fontSize: 11, color: 'var(--text-dim)', display: 'block', marginBottom: 3, textTransform: 'uppercase', letterSpacing: '0.05em' }
