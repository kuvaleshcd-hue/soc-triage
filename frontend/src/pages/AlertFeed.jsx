import React, { useEffect, useState } from 'react'
import { fetchAlerts, submitFeedback } from '../utils/api'
import { RefreshCw, ThumbsUp, ThumbsDown, AlertOctagon } from 'lucide-react'

const SEV_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 }

function SevBadge({ s }) {
  return <span className={`badge badge-${s?.toLowerCase()}`}>{s}</span>
}

export default function AlertFeed({ refresh }) {
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('All')
  const [expanded, setExpanded] = useState(null)
  const [feedbacks, setFeedbacks] = useState({})

  const load = async () => {
    setLoading(true)
    try {
      const data = await fetchAlerts(100)
      setAlerts(data.alerts || [])
    } finally { setLoading(false) }
  }

  useEffect(() => { load() }, [refresh])

  const filtered = alerts
    .filter(a => filter === 'All' || a.severity === filter)
    .sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity])

  const handleFeedback = async (id, fb) => {
    await submitFeedback(id, fb)
    setFeedbacks(f => ({ ...f, [id]: fb }))
  }

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h1 style={{ fontSize: 22, fontWeight: 700 }}>Alert Feed</h1>
          <p style={{ color: 'var(--text-dim)', fontSize: 13, marginTop: 2 }}>{filtered.length} alerts</p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          {['All', 'Critical', 'High', 'Medium', 'Low'].map(f => (
            <button key={f} onClick={() => setFilter(f)} style={{
              padding: '5px 12px', borderRadius: 5, fontSize: 12, fontWeight: 500,
              background: filter === f ? 'rgba(0,212,255,0.1)' : 'transparent',
              color: filter === f ? 'var(--accent)' : 'var(--text-dim)',
              border: `1px solid ${filter === f ? 'var(--accent)' : 'var(--border)'}`,
              cursor: 'pointer'
            }}>{f}</button>
          ))}
          <button onClick={load} style={{
            padding: '5px 10px', borderRadius: 5, background: 'var(--bg3)',
            border: '1px solid var(--border)', color: 'var(--text-dim)', cursor: 'pointer', display: 'flex'
          }}>
            <RefreshCw size={14} />
          </button>
        </div>
      </div>

      {loading ? (
        <div style={{ color: 'var(--text-dim)', textAlign: 'center', padding: 48 }}>Loading alerts...</div>
      ) : filtered.length === 0 ? (
        <div style={{ color: 'var(--text-dim)', textAlign: 'center', padding: 48 }}>
          <AlertOctagon size={32} style={{ marginBottom: 8, opacity: 0.3 }} />
          <div>No alerts yet. Use Triage page or generate demo alerts.</div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          {filtered.map(a => (
            <div key={a.id} style={{
              background: 'var(--bg2)', border: `1px solid ${expanded === a.id ? 'var(--accent)' : 'var(--border)'}`,
              borderLeft: `3px solid var(--${a.severity?.toLowerCase()})`,
              borderRadius: 8, overflow: 'hidden', transition: 'border-color 0.15s'
            }}>
              {/* Row */}
              <div
                onClick={() => setExpanded(expanded === a.id ? null : a.id)}
                style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '10px 14px', cursor: 'pointer' }}
              >
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, color: 'var(--accent)', minWidth: 70 }}>#{a.id}</span>
                <SevBadge s={a.severity} />
                <span style={{ fontWeight: 600, fontSize: 13, flex: 1 }}>{a.threat_type}</span>
                <span style={{ fontFamily: 'var(--font-mono)', fontSize: 12, color: 'var(--text-dim)', minWidth: 120 }}>{a.src_ip} → {a.dst_ip}:{a.dst_port}</span>
                <span style={{ fontSize: 11, color: 'var(--text-mute)', minWidth: 140, textAlign: 'right' }}>{a.timestamp_str}</span>
                <span style={{ fontSize: 11, color: 'var(--text-mute)' }}>{a.alert_source}</span>
                {(feedbacks[a.id] || a.feedback) && (
                  <span style={{
                    fontSize: 10, padding: '2px 6px', borderRadius: 3,
                    background: feedbacks[a.id] === 'false_positive' || a.feedback === 'false_positive' ? 'rgba(255,215,0,0.1)' : 'rgba(0,255,157,0.1)',
                    color: feedbacks[a.id] === 'false_positive' || a.feedback === 'false_positive' ? 'var(--yellow)' : 'var(--green)'
                  }}>
                    {feedbacks[a.id] || a.feedback}
                  </span>
                )}
              </div>

              {/* Expanded */}
              {expanded === a.id && (
                <div style={{ borderTop: '1px solid var(--border)', padding: 16, background: 'var(--bg3)' }}>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10, marginBottom: 14 }}>
                    {[
                      ['Protocol', a.protocol],
                      ['Packets', a.packet_count],
                      ['Bytes Sent', a.bytes_sent?.toLocaleString()],
                      ['Duration', `${a.duration}s`],
                      ['MITRE Tactic', a.mitre_tactic],
                      ['MITRE Tech', a.mitre_technique],
                      ['Rule', a.rule_triggered || 'ML Only'],
                      ['Confidence', `${a.confidence}%`],
                    ].map(([l, v]) => (
                      <div key={l}>
                        <div style={{ fontSize: 10, color: 'var(--text-mute)', marginBottom: 2 }}>{l}</div>
                        <div style={{ fontSize: 12, fontFamily: 'var(--font-mono)' }}>{v || '—'}</div>
                      </div>
                    ))}
                  </div>

                  {/* Geo */}
                  {a.enrichment?.geo?.country && a.enrichment.geo.country !== 'Unknown' && (
                    <div style={{ marginBottom: 12, padding: 10, background: 'var(--bg2)', borderRadius: 6, fontSize: 12, display: 'flex', gap: 20 }}>
                      <span>🌍 {a.enrichment.geo.city}, {a.enrichment.geo.country}</span>
                      <span style={{ color: 'var(--text-dim)' }}>{a.enrichment.geo.isp}</span>
                    </div>
                  )}

                  {/* LLM */}
                  {a.llm_analysis && (
                    <div style={{
                      padding: 12, background: 'var(--bg2)', borderRadius: 6,
                      border: '1px solid var(--border)', fontSize: 12,
                      fontFamily: 'var(--font-mono)', whiteSpace: 'pre-wrap', lineHeight: 1.7,
                      maxHeight: 300, overflowY: 'auto', marginBottom: 12
                    }}>{a.llm_analysis}</div>
                  )}

                  {/* Feedback */}
                  {!feedbacks[a.id] && !a.feedback && (
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <span style={{ fontSize: 11, color: 'var(--text-dim)' }}>Was this triage accurate?</span>
                      <button onClick={() => handleFeedback(a.id, 'correct')} style={fbBtn('#00ff9d')}>
                        <ThumbsUp size={12} /> Correct
                      </button>
                      <button onClick={() => handleFeedback(a.id, 'incorrect')} style={fbBtn('#ff3355')}>
                        <ThumbsDown size={12} /> Incorrect
                      </button>
                      <button onClick={() => handleFeedback(a.id, 'false_positive')} style={fbBtn('#ffd700')}>
                        False Positive
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

const fbBtn = (color) => ({
  display: 'flex', alignItems: 'center', gap: 4,
  padding: '4px 10px', borderRadius: 5, fontSize: 11, cursor: 'pointer',
  background: `${color}15`, color, border: `1px solid ${color}40`
})
