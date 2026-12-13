import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useSamples } from '../app/samples'
import { UrlFindingDetails } from '../components/analysis/UrlFindingDetails'
import { SampleNotice, SamplePicker } from '../components/demo/SampleParts'
import { HistoryTable } from '../components/history/HistoryTable'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { Notice } from '../components/ui/Notice'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState, SkeletonRows } from '../components/ui/StateViews'
import { useApiMutation } from '../hooks/useApiMutation'
import { useApiQuery } from '../hooks/useApiQuery'
import { useI18n } from '../i18n/i18n'
import { checkUrl, getHistory } from '../services/api/endpoints'
import { formatNumber } from '../utils/format'
import { MAX_URL_LENGTH, validateUrl } from '../utils/validation'

export function ScannerPage() {
  const { t } = useI18n()
  const [url, setUrl] = useState('')
  const [validationError, setValidationError] = useState<string | null>(null)
  const scan = useApiMutation((value: string, signal) => checkUrl(value, signal))
  const recent = useApiQuery(`recent-url-scans:${scan.data?.id ?? ''}`, (signal) =>
    getHistory({ type: 'url', limit: 6 }, signal),
  )
  const { sampleFor } = useSamples()
  const resultHeadingRef = useRef<HTMLSpanElement>(null)
  const navigate = useNavigate()
  const inputId = useId()
  const hintId = useId()
  const errorId = useId()
  const loadedSample = url ? sampleFor(url) : undefined

  useEffect(() => {
    if (scan.status === 'success') resultHeadingRef.current?.focus()
  }, [scan.status, scan.data])

  function submit(event?: FormEvent) {
    event?.preventDefault()
    const result = validateUrl(url)
    if (!result.ok) {
      setValidationError(result.error)
      return
    }
    setValidationError(null)
    void scan.run(result.value)
  }

  return (
    <>
      <PageHeader
        eyebrow={t('Investigate')}
        title={t('URL Scanner')}
        description={t(
          "Inspect a link's structure for phishing indicators — brand impersonation, typosquatting, encoding tricks, and more — without ever visiting it.",
        )}
      />

      <div className="stack">
        <Card>
          <form className="stack stack--sm" onSubmit={submit} noValidate>
            <div className="field">
              <label className="field__label" htmlFor={inputId}>
                {t('URL or hostname')}
              </label>
              <div className="row" style={{ flexWrap: 'nowrap', alignItems: 'stretch' }}>
                <div className="input-with-icon" style={{ flex: 1 }}>
                  <Icon name="link" />
                  <input
                    id={inputId}
                    className="input input--mono"
                    type="text"
                    dir="ltr"
                    inputMode="url"
                    autoComplete="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    value={url}
                    onChange={(event) => {
                      setUrl(event.target.value)
                      if (validationError) setValidationError(null)
                    }}
                    placeholder="https://example.com/login"
                    aria-invalid={validationError ? true : undefined}
                    aria-describedby={`${hintId}${validationError ? ` ${errorId}` : ''}`}
                  />
                </div>
                <Button type="submit" variant="primary" icon="search" loading={scan.status === 'pending'}>
                  {scan.status === 'pending' ? t('Scanning…') : t('Scan URL')}
                </Button>
              </div>
              <span id={hintId} className="field__hint">
                {t(
                  'http(s) URLs or bare hostnames. The scan is offline: no request, DNS lookup, or redirect is made to the destination.',
                )}
              </span>
              {validationError && (
                <p id={errorId} className="field__error" role="alert">
                  <Icon name="alert" size={14} />
                  {t(validationError, { max: formatNumber(MAX_URL_LENGTH) })}
                </p>
              )}
            </div>
            <SamplePicker
              kind="url"
              onPick={(sample) => {
                setUrl(sample.text)
                setValidationError(null)
                scan.reset()
              }}
            />
            {loadedSample && <SampleNotice sample={loadedSample} />}
          </form>
        </Card>

        <div className="grid grid--main-side">
          <Card
            title={
              <span ref={resultHeadingRef} tabIndex={-1} style={{ outline: 'none' }}>
                {t('Scan result')}
              </span>
            }
            actions={
              scan.data && scan.status === 'success' ? (
                <Link className="btn btn--ghost btn--sm" to={`/history?id=${encodeURIComponent(scan.data.id)}`}>
                  {t('Open in history')}
                </Link>
              ) : undefined
            }
          >
            <div aria-busy={scan.status === 'pending'}>
              {scan.status === 'idle' && (
                <EmptyState icon="link" title={t('No URL scanned yet')}>
                  {t(
                    "You'll see the classification, every indicator that contributed to the score, and a breakdown of the URL's structure.",
                  )}
                </EmptyState>
              )}
              {scan.status === 'pending' && <LoadingState label={t('Scanning URL…')} />}
              {scan.status === 'error' && scan.error && (
                <ErrorState error={scan.error} title={t('Scan failed')} onRetry={() => submit()} />
              )}
              {scan.status === 'success' && scan.data && <UrlFindingDetails finding={scan.data} />}
            </div>
          </Card>

          <div className="stack">
            <Card title={t('Recent URL scans')} flush>
              {recent.error?.isFeatureDisabled ? (
                <EmptyState compact icon="lock" title={t('History disabled')}>
                  {t('The server does not expose history.')}
                </EmptyState>
              ) : recent.error ? (
                <ErrorState compact error={recent.error} onRetry={recent.reload} />
              ) : !recent.data ? (
                <SkeletonRows rows={4} label={t('Loading recent scans')} />
              ) : recent.data.results.length === 0 ? (
                <EmptyState compact title={t('No URL scans yet')} />
              ) : (
                <HistoryTable
                  caption={t('Recent URL scans')}
                  records={recent.data.results}
                  relativeTime
                  onSelect={(record) => navigate(`/history?id=${encodeURIComponent(record.id)}`)}
                />
              )}
            </Card>
            <Notice tone="info">
              <strong>{t("What this scan can't tell you.")}</strong>{' '}
              {t(
                'It checks only the URL text against local rules. It cannot see the page content, hosting reputation, or certificate, so a low score is not proof of safety.',
              )}
            </Notice>
          </div>
        </div>
      </div>
    </>
  )
}
