import { useState } from 'react'

function CopyButton({ text }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 1200)
    } catch {
      /* clipboard unavailable */
    }
  }
  return (
    <button className="copy-btn" onClick={copy} title="Copy command">
      {copied ? 'Copied' : 'Copy'}
    </button>
  )
}

function Checklist({ steps, done: controlledDone, onToggle }) {
  const [localDone, setLocalDone] = useState(() => steps.map(() => false))
  const done = controlledDone ?? localDone
  const toggle = (i) => {
    if (onToggle) onToggle(i)
    else setLocalDone((d) => d.map((v, j) => (j === i ? !v : v)))
  }
  const count = steps.filter((_, i) => Boolean(done[i])).length

  return (
    <div className="checklist">
      <div className="checklist-progress">{count}/{steps.length} checked</div>
      <ol>
        {steps.map((s, i) => (
          <li key={i} className={done[i] ? 'done' : ''}>
            <label>
              <input type="checkbox" checked={Boolean(done[i])} onChange={() => toggle(i)} />
              <span>{s.step}</span>
            </label>
            {s.command && (
              <div className="command">
                <code>{s.command}</code>
                <CopyButton text={s.command} />
              </div>
            )}
          </li>
        ))}
      </ol>
    </div>
  )
}

export default Checklist
