import { useId } from 'react'
import { useSamples } from '../../app/samples'
import { useI18n } from '../../i18n/i18n'
import { localizeError } from '../../services/api/errors'
import type { DemoSample } from '../../types/api'
import { Icon } from '../ui/Icon'
import { Notice } from '../ui/Notice'
import { SAMPLE_LABEL_TEXT, SAMPLE_LANGUAGE_TEXT, sampleTitle } from './sampleText'

/** Marks text that came from the synthetic demo set (history rows, results). */
export function SampleBadge({ sample }: { sample: DemoSample }) {
  const { t, lang } = useI18n()
  return (
    <span className="badge badge--neutral sample-badge" title={sampleTitle(sample, lang)}>
      <Icon name="sparkle" size={12} />
      {t('Synthetic sample')}
    </span>
  )
}

/** Explains a loaded sample: its label describes the text, the result is computed live. */
export function SampleNotice({ sample }: { sample: DemoSample }) {
  const { t, lang } = useI18n()
  return (
    <Notice tone="info" icon="sparkle">
      <strong>{t('Synthetic sample: {title}', { title: sampleTitle(sample, lang) })}</strong>{' '}
      {t('{label} · {language}.', {
        label: t(SAMPLE_LABEL_TEXT[sample.label]),
        language: t(SAMPLE_LANGUAGE_TEXT[sample.language]),
      })}{' '}
      {t('The label says what the text was written to represent. The analysis result is computed live by the engine and is not the label.')}
    </Notice>
  )
}

/** A select of the synthetic samples of one kind, grouped by what they were written as. */
export function SamplePicker({ kind, onPick }: { kind: DemoSample['kind']; onPick: (sample: DemoSample) => void }) {
  const samples = useSamples()
  const i18n = useI18n()
  const { t, lang } = i18n
  const id = useId()
  const list = (samples.data?.samples ?? []).filter((sample) => sample.kind === kind)
  const groups = (['phishing', 'suspicious', 'legitimate'] as const)
    .map((label) => ({ label, items: list.filter((sample) => sample.label === label) }))
    .filter((group) => group.items.length > 0)

  if (samples.status === 'error' && samples.error) {
    return (
      <p className="field__hint">
        {t('Samples are unavailable: {reason}', { reason: localizeError(samples.error, i18n) })}
      </p>
    )
  }

  return (
    <div className="field sample-picker">
      <label className="field__label" htmlFor={id}>
        {t('Load a synthetic sample')}
      </label>
      <select
        id={id}
        className="select"
        value=""
        disabled={samples.status !== 'ready' || list.length === 0}
        onChange={(event) => {
          const sample = list.find((item) => item.id === event.target.value)
          if (sample) onPick(sample)
        }}
      >
        <option value="">{samples.status === 'ready' ? t('Choose a sample…') : t('Loading samples…')}</option>
        {groups.map((group) => (
          <optgroup key={group.label} label={t(SAMPLE_LABEL_TEXT[group.label])}>
            {group.items.map((sample) => (
              <option key={sample.id} value={sample.id}>
                {sampleTitle(sample, lang)}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
    </div>
  )
}
