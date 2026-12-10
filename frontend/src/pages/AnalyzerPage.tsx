import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { Link } from 'react-router-dom'
import { MessageAnalysisDetails } from '../components/analysis/MessageAnalysisDetails'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { Notice } from '../components/ui/Notice'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/StateViews'
import { useApiMutation } from '../hooks/useApiMutation'
import { analyzeMessage } from '../services/api/endpoints'
import { formatNumber } from '../utils/format'
import { MAX_MESSAGE_LENGTH, validateMessage } from '../utils/validation'

/** A clearly-labelled training sample so a new user can see a populated result. */
const SAMPLE_MESSAGE = `URGENT: Your account has been suspended due to unauthorized activity.

Verify your password within 24 hours at http://paypa1-secure-login.com/verify or your account will be permanently locked.

Security Team`

export function AnalyzerPage() {
  const [message, setMessage] = useState('')
  const [validationError, setValidationError] = useState<string | null>(null)
  const analysis = useApiMutation((text: string, signal) => analyzeMessage(text, signal))
  const resultHeadingRef = useRef<HTMLSpanElement>(null)
  const inputId = useId()
  const hintId = useId()
  const errorId = useId()

  useEffect(() => {
    if (analysis.status === 'success') resultHeadingRef.current?.focus()
  }, [analysis.status, analysis.data])

  function submit(event?: FormEvent) {
    event?.preventDefault()
    const result = validateMessage(message)
    if (!result.ok) {
      setValidationError(result.error)
      return
    }
    setValidationError(null)
    void analysis.run(result.value)
  }

  function handleKeyDown(event: KeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) submit()
  }

  function clear() {
    setMessage('')
    setValidationError(null)
    analysis.reset()
  }

  const length = message.trim().length
  const overLimit = length > MAX_MESSAGE_LENGTH

  return (
    <>
      <PageHeader
        eyebrow="Investigate"
        title="Message Analyzer"
        description="Paste an email, SMS, or chat message. Phishing Guard scores risky language, social-engineering tactics, and every link it contains, and explains each finding."
      />

      <div className="grid grid--2" style={{ alignItems: 'start' }}>
        <Card title="Message" subtitle="Include the full text and any links exactly as received.">
          <form className="stack" onSubmit={submit} noValidate>
            <div className="field">
              <label className="field__label" htmlFor={inputId}>
                Message content
              </label>
              <textarea
                id={inputId}
                className="textarea"
                value={message}
                onChange={(event) => {
                  setMessage(event.target.value)
                  if (validationError) setValidationError(null)
                }}
                onKeyDown={handleKeyDown}
                placeholder="Paste the suspicious message here…"
                spellCheck={false}
                aria-invalid={validationError ? true : undefined}
                aria-describedby={`${hintId}${validationError ? ` ${errorId}` : ''}`}
              />
              <div className="row row--between">
                <span id={hintId} className="field__hint">
                  Ctrl + Enter to analyze · Links are analyzed offline and never opened.
                </span>
                <span className={`field__hint tabular${overLimit ? ' field__error' : ''}`}>
                  {formatNumber(length)} / {formatNumber(MAX_MESSAGE_LENGTH)}
                </span>
              </div>
              {validationError && (
                <p id={errorId} className="field__error" role="alert">
                  <Icon name="alert" size={14} />
                  {validationError}
                </p>
              )}
            </div>
            <div className="form-actions">
              <div className="row">
                <Button type="submit" variant="primary" icon="shield" loading={analysis.status === 'pending'}>
                  {analysis.status === 'pending' ? 'Analyzing…' : 'Analyze message'}
                </Button>
                <Button variant="ghost" onClick={clear} disabled={!message && analysis.status === 'idle'}>
                  Clear
                </Button>
              </div>
              <Button variant="ghost" size="sm" onClick={() => setMessage(SAMPLE_MESSAGE)}>
                Insert sample phishing text
              </Button>
            </div>
            <Notice>
              The text is sent only to your Phishing Guard backend. If the server has the optional AI layer enabled, it
              is also sent to Anthropic for semantic analysis. Analyses may be kept in the server's in-memory history.
            </Notice>
          </form>
        </Card>

        <Card
          title={
            <span ref={resultHeadingRef} tabIndex={-1} style={{ outline: 'none' }}>
              Analysis result
            </span>
          }
          actions={
            analysis.data && analysis.status === 'success' ? (
              <Link className="btn btn--ghost btn--sm" to={`/history?id=${encodeURIComponent(analysis.data.id)}`}>
                Open in history
              </Link>
            ) : undefined
          }
        >
          <div aria-busy={analysis.status === 'pending'}>
            {analysis.status === 'idle' && (
              <EmptyState icon="shield" title="No message analyzed yet">
                Results appear here with a risk score, the tactics detected, and recommended next steps.
              </EmptyState>
            )}
            {analysis.status === 'pending' && <LoadingState label="Analyzing message…" />}
            {analysis.status === 'error' && analysis.error && (
              <ErrorState error={analysis.error} title="Analysis failed" onRetry={() => submit()} />
            )}
            {analysis.status === 'success' && analysis.data && <MessageAnalysisDetails result={analysis.data} />}
          </div>
        </Card>
      </div>
    </>
  )
}
