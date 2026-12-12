import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useSamples } from '../app/samples'
import { MessageAnalysisDetails } from '../components/analysis/MessageAnalysisDetails'
import { UrlFindingDetails } from '../components/analysis/UrlFindingDetails'
import { DEMO_STEPS, type DemoStep } from '../components/demo/demoSteps'
import { SAMPLE_LABEL_TEXT, SAMPLE_LANGUAGE_TEXT, sampleTitle } from '../components/demo/sampleText'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { Notice } from '../components/ui/Notice'
import { PageHeader } from '../components/ui/PageHeader'
import { RiskBadge } from '../components/ui/RiskBadge'
import { ErrorState, LoadingState } from '../components/ui/StateViews'
import { UntrustedText } from '../components/ui/UntrustedText'
import { useI18n } from '../i18n/i18n'
import { analyzeMessage, checkUrl } from '../services/api/endpoints'
import { toApiError, type ApiError } from '../services/api/errors'
import type { DemoSample, MessageAnalysis, UrlScan } from '../types/api'

type StepRun =
  | { status: 'pending' }
  | { status: 'error'; error: ApiError }
  | { status: 'success'; kind: 'message'; result: MessageAnalysis }
  | { status: 'success'; kind: 'url'; result: UrlScan }

function runLevel(run: StepRun | undefined): string | null {
  if (run?.status !== 'success') return null
  return run.kind === 'message' ? run.result.overall_level : run.result.level
}

export function DemoPage() {
  const { t, lang } = useI18n()
  const samples = useSamples()
  const [active, setActive] = useState(0)
  const [runs, setRuns] = useState<Record<string, StepRun>>({})
  const controllerRef = useRef<AbortController | null>(null)
  const resultRef = useRef<HTMLDivElement>(null)

  useEffect(() => () => controllerRef.current?.abort(), [])

  const byId = new Map((samples.data?.samples ?? []).map((sample) => [sample.id, sample] as const))
  const step = DEMO_STEPS[active]
  const sample = byId.get(step.sampleId)
  const run = runs[step.sampleId]

  async function runStep(current: DemoStep, text: string) {
    controllerRef.current?.abort()
    const controller = new AbortController()
    controllerRef.current = controller
    setRuns((previous) => ({ ...previous, [current.sampleId]: { status: 'pending' } }))
    try {
      const next: StepRun =
        current.kind === 'url'
          ? { status: 'success', kind: 'url', result: await checkUrl(text, controller.signal) }
          : { status: 'success', kind: 'message', result: await analyzeMessage(text, controller.signal) }
      if (controller.signal.aborted) return
      setRuns((previous) => ({ ...previous, [current.sampleId]: next }))
      resultRef.current?.focus()
    } catch (caught) {
      const error = toApiError(caught)
      if (error.kind === 'aborted') return
      setRuns((previous) => ({ ...previous, [current.sampleId]: { status: 'error', error } }))
    }
  }

  function select(index: number) {
    controllerRef.current?.abort()
    // A request cancelled by leaving its step is shown as not run.
    setRuns((previous) =>
      Object.fromEntries(Object.entries(previous).filter(([, value]) => value.status !== 'pending')),
    )
    setActive(index)
  }

  const header = (
    <PageHeader
      eyebrow={t('Investigate')}
      title={t('Guided demo')}
      description={t(
        'Five synthetic samples, analyzed live by this backend. Each step explains what to look for in the result.',
      )}
    />
  )

  if (samples.status === 'error' && samples.error) {
    return (
      <>
        {header}
        <Card>
          <ErrorState error={samples.error} title={t('Could not load the demo samples')} onRetry={samples.load} />
        </Card>
      </>
    )
  }

  if (samples.status !== 'ready') {
    return (
      <>
        {header}
        <Card>
          <LoadingState label={t('Loading samples…')} />
        </Card>
      </>
    )
  }

  return (
    <>
      {header}
      <div className="stack">
        <Notice tone="info" icon="sparkle">
          <strong>{t('Live results from synthetic samples.')}</strong>{' '}
          {t(
            'Every sample was written for this demo and contains no real people, credentials or working malicious links. Running a step sends its text to the same analysis endpoint as any other input, under the same limits, and the result is computed now — nothing on this page is precomputed. Demo analyses are recorded in history like any other.',
          )}
        </Notice>

        <div className="demo">
          <nav aria-label={t('Demo steps')}>
            <ol className="demo-steps">
              {DEMO_STEPS.map((item, index) => {
                const level = runLevel(runs[item.sampleId])
                return (
                  <li key={item.sampleId}>
                    <button
                      type="button"
                      className="demo-step"
                      aria-current={index === active ? 'step' : undefined}
                      onClick={() => select(index)}
                    >
                      <span className="demo-step__number" aria-hidden="true">
                        {index + 1}
                      </span>
                      <span className="demo-step__text">
                        <span className="demo-step__title">{t(item.title)}</span>
                        <span className="demo-step__meta">
                          {level ? <RiskBadge level={level} /> : t(item.kind === 'url' ? 'URL scan' : 'Message')}
                        </span>
                      </span>
                    </button>
                  </li>
                )
              })}
            </ol>
          </nav>

          <div className="stack">
            <Card
              title={t('Step {number} of {total}: {title}', {
                number: active + 1,
                total: DEMO_STEPS.length,
                title: t(step.title),
              })}
              subtitle={t(step.purpose)}
            >
              {!sample ? (
                <Notice tone="warning">
                  {t('This step’s sample is not served by this backend, so it cannot be run.')}
                </Notice>
              ) : (
                <div className="stack">
                  <SampleFacts sample={sample} lang={lang} />
                  <UntrustedText
                    text={sample.text}
                    label={t(sample.kind === 'url' ? 'Synthetic URL' : 'Synthetic message')}
                  />
                  <p className="demo-look-for">
                    <Icon name="eye" size={14} />
                    <span>
                      <strong>{t('What to look for:')}</strong> {t(step.lookFor)}
                    </span>
                  </p>
                  <div className="form-actions">
                    <div className="row">
                      <Button
                        variant="primary"
                        icon={sample.kind === 'url' ? 'search' : 'shield'}
                        loading={run?.status === 'pending'}
                        onClick={() => void runStep(step, sample.text)}
                      >
                        {run?.status === 'success' ? t('Run again') : t('Run this step')}
                      </Button>
                      {active < DEMO_STEPS.length - 1 && (
                        <Button variant="ghost" onClick={() => select(active + 1)}>
                          {t('Next step')} <Icon name="arrow" />
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </Card>

            <div ref={resultRef} tabIndex={-1} className="demo-result" aria-live="polite">
              {sample && run?.status === 'pending' && (
                <Card>
                  <LoadingState label={t('Analyzing…')} />
                </Card>
              )}
              {sample && run?.status === 'error' && (
                <Card>
                  <ErrorState
                    error={run.error}
                    title={t('Analysis failed')}
                    onRetry={() => void runStep(step, sample.text)}
                  />
                </Card>
              )}
              {run?.status === 'success' && (
                <Card
                  title={t('Live result')}
                  subtitle={t('Computed by the engine just now. The sample label above is not part of it.')}
                  actions={
                    <Link className="btn btn--ghost btn--sm" to={`/history?id=${encodeURIComponent(run.result.id)}`}>
                      {t('Open in history')}
                    </Link>
                  }
                >
                  {run.kind === 'message' ? (
                    <MessageAnalysisDetails result={run.result} />
                  ) : (
                    <UrlFindingDetails finding={run.result} />
                  )}
                </Card>
              )}
              {sample && !run && (
                <p className="demo-hint">{t('Run this step to see the live result and its explanation.')}</p>
              )}
            </div>

            {active === DEMO_STEPS.length - 1 && (
              <Notice>
                {t('That is the whole demo. Try your own text in the Message Analyzer or URL Scanner.')}{' '}
                <Link to="/analyze">{t('Message Analyzer')}</Link> · <Link to="/scan">{t('URL Scanner')}</Link>
              </Notice>
            )}
          </div>
        </div>
      </div>
    </>
  )
}

function SampleFacts({ sample, lang }: { sample: DemoSample; lang: 'en' | 'ar' }) {
  const { t } = useI18n()
  return (
    <dl className="kv kv--compact">
      <dt>{t('Sample')}</dt>
      <dd>{sampleTitle(sample, lang)}</dd>
      <dt>{t('Label')}</dt>
      <dd>
        {t(SAMPLE_LABEL_TEXT[sample.label])}{' '}
        <span className="subtle">{t('(the label, not a result)')}</span>
      </dd>
      <dt>{t('Language')}</dt>
      <dd>{t(SAMPLE_LANGUAGE_TEXT[sample.language])}</dd>
    </dl>
  )
}
