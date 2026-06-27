const BASE = '/api'

export async function fetchAlerts(limit = 50, severity = null) {
  const params = new URLSearchParams({ limit })
  if (severity) params.set('severity', severity)
  const r = await fetch(`${BASE}/alerts?${params}`)
  return r.json()
}

export async function fetchStats() {
  const r = await fetch(`${BASE}/stats`)
  return r.json()
}

export async function submitAlert(data) {
  const r = await fetch(`${BASE}/triage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  })
  return r.json()
}

export async function generateDemo() {
  const r = await fetch(`${BASE}/demo/generate`, { method: 'POST' })
  return r.json()
}

export async function submitFeedback(alertId, feedback) {
  const r = await fetch(`${BASE}/alerts/${alertId}/feedback`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ feedback })
  })
  return r.json()
}

export function streamTriage(data, onMeta, onToken, onDone, onError) {
  fetch(`${BASE}/triage/stream`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  }).then(res => {
    const reader = res.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''

    function read() {
      reader.read().then(({ done, value }) => {
        if (done) { onDone(); return }
        buffer += decoder.decode(value, { stream: true })
        const lines = buffer.split('\n')
        buffer = lines.pop()
        for (const line of lines) {
          if (line.startsWith('data: ')) {
            try {
              const msg = JSON.parse(line.slice(6))
              if (msg.type === 'meta')  onMeta(msg.data)
              if (msg.type === 'token') onToken(msg.text)
              if (msg.type === 'done')  onDone(msg.alert_id)
              if (msg.type === 'error') onError(msg.message)
            } catch {}
          }
        }
        read()
      })
    }
    read()
  }).catch(onError)
}
