import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent } from 'react'
import { Link } from 'react-router-dom'
import { useSamples } from '../app/samples'
import { MessageAnalysisDetails } from '../components/analysis/MessageAnalysisDetails'
import { SampleNotice, SamplePicker } from '../components/demo/SampleParts'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { Notice } from '../components/ui/Notice'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/StateViews'
import { useApiMutation } from '../hooks/useApiMutation'
import { useI18n } from '../i18n/i18n'
import { analyzeMessage } from '../services/api/endpoints'
import { formatNumber } from '../utils/format'
import { MAX_MESSAGE_LENGTH, validateMessage } from '../utils/validation'

export function AnalyzerPage() {
  const { t } = useI18n()
  const [message, setMessage] = useState('')
  const [validationError, setValidationError] = useState<string | null>(null)
  const analysis = useApiMutation((text: string, signal) => analyzeMessage(text, signal))
  const { sampleFor } = useSamples()
  const resultHeadingRef = useRef<HTMLSpanElement>(null)
  const inputId = useId()
  const hintId = useId()
  const errorId = useId()
  const loadedSample = message ? sampleFor(message) : undefined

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
        eyebrow={t('Investigate')}
        title={t('Message Analyzer')}
        description={t(
          'Paste an email, SMS, or chat message in Arabic or English. Phishing Guard scores risky language, social-engineering tactics, and every link it contains, and explains each finding.',
        )}
      />

      <div className="grid grid--2" style={{ alignItems: 'start' }}>
        <Card title={t('Message')} subtitle={t('Include the full text and any links exactly as received.')}>
          <form className="stack" onSubmit={submit} noValidate>
            <SamplePicker
              kind="message"
              onPick={(sample) => {
                setMessage(sample.text)
                setValidationError(null)
                analysis.reset()
              }}
            />
            <div className="field">
              <label className="field__label" htmlFor={inputId}>
                {t('Message content')}
              </label>
              <textarea
                id={inputId}
                className="textarea"
                dir="auto"
                value={message}
                onChange={(event) => {
                  setMessage(event.target.value)
                  if (validationError) setValidationError(null)
                }}
                onKeyDown={handleKeyDown}
                placeholder={t('Paste the suspicious message here…')}
                spellCheck={false}
                aria-invalid={validationError ? true : undefined}
                aria-describedby={`${hintId}${validationError ? ` ${errorId}` : ''}`}
              />
              <div className="row row--between">
                <span id={hintId} className="field__hint">
                  {t('Ctrl + Enter to analyze · Links are analyzed offline and never opened.')}
                </span>
                <span className={`field__hint tabular${overLimit ? ' field__error' : ''}`}>
                  {formatNumber(length)} / {formatNumber(MAX_MESSAGE_LENGTH)}
                </span>
              </div>
              {validationError && (
                <p id={errorId} className="field__error" role="alert">
                  <Icon name="alert" size={14} />
                  {t(validationError, { max: formatNumber(MAX_MESSAGE_LENGTH) })}
                </p>
              )}
            </div>
            {loadedSample && <SampleNotice sample={loadedSample} />}
            <div className="form-actions">
              <div className="row">
                <Button type="submit" variant="primary" icon="shield" loading={analysis.status === 'pending'}>
                  {analysis.status === 'pending' ? t('Analyzing…') : t('Analyze message')}
                </Button>
                <Button variant="ghost" onClick={clear} disabled={!message && analysis.status === 'idle'}>
                  {t('Clear')}
                </Button>
              </div>
              <Link className="btn btn--ghost btn--sm" to="/demo">
                <Icon name="sparkle" /> {t('Guided demo')}
              </Link>
            </div>
            <Notice>
              {t(
                "The text is sent only to your Phishing Guard backend. If the server has the optional AI layer enabled, it is also sent to Anthropic for semantic analysis. Analyses may be kept in the server's history.",
              )}
            </Notice>
          </form>
        </Card>

        <Card
          title={
            <span ref={resultHeadingRef} tabIndex={-1} style={{ outline: 'none' }}>
              {t('Analysis result')}
            </span>
          }
          actions={
            analysis.data && analysis.status === 'success' ? (
              <Link className="btn btn--ghost btn--sm" to={`/history?id=${encodeURIComponent(analysis.data.id)}`}>
                {t('Open in history')}
              </Link>
            ) : undefined
          }
        >
          <div aria-busy={analysis.status === 'pending'}>
            {analysis.status === 'idle' && (
              <EmptyState icon="shield" title={t('No message analyzed yet')}>
                {t('Results appear here with a risk score, the tactics detected, and recommended next steps.')}
              </EmptyState>
            )}
            {analysis.status === 'pending' && <LoadingState label={t('Analyzing message…')} />}
            {analysis.status === 'error' && analysis.error && (
              <ErrorState error={analysis.error} title={t('Analysis failed')} onRetry={() => submit()} />
            )}
            {analysis.status === 'success' && analysis.data && <MessageAnalysisDetails result={analysis.data} />}
          </div>
        </Card>
      </div>
    </>
  )
}
