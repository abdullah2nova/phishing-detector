import { msg, useI18n } from '../i18n/i18n'

const stepNames = {
  avoid_interaction: msg('Do not open links or attachments, submit credentials, or send money.'),
  verify_sender: msg('Verify the sender through a known independent channel.'),
  verify_destination: msg('Verify the destination through the official service, not the supplied link.'),
  prioritise_review: msg('Prioritise human review according to local procedure.'),
  low_not_safe: msg('Low risk does not establish safety.'),
  preserve_review: msg('Preserve the recorded review decision and timeline.'),
  record_inconclusive_if_uncertain: msg('Record an inconclusive decision if evidence is insufficient.'),
}
const comparisons = {
  pending_review: msg('Awaiting review'),
  inconclusive_review: msg('Inconclusive human review'),
  medium_review: msg('Medium-risk review: no directional comparison.'),
  contrast_review: msg('Review contrasts with the reported risk band. Inspect further.'),
  aligned_review: msg('Review aligns with the reported risk band.'),
}
const confidenceNames = { low: msg('Low'), medium: msg('Medium'), high: msg('High') }

export interface Investigation {
  schema: 'soc_investigation_v1'
  basis: 'metadata_only' | 'source_unavailable' | 'message_contribution' | 'url_strength'
  engine: string | null
  rules_score: number | null
  confidence: keyof typeof confidenceNames | null
  additional_score_layer: boolean
  signals: Array<{ code: string; points: number; title: string; description: string; title_ar: string; description_ar: string }>
  steps: Array<keyof typeof stepNames>
  comparison: keyof typeof comparisons
  feedback_state: 'pending' | 'conclusive_review' | 'inconclusive'
}

export function IncidentInvestigation({ data }: { data: Investigation }) {
  const { t, lang } = useI18n()
  const source = data.basis === 'message_contribution' || data.basis === 'url_strength'
  return (
    <section className="stack stack--sm">
      <h3>{t('Investigation assistance')}</h3>
      <p className="subtle">{t('Read-only guidance. A human reviewer makes the final decision.')}</p>
      {!source ? (
        <p className="subtle">{t(data.basis === 'metadata_only' ? 'Evidence is available only to the analysis owner.' : 'Stored evidence is unavailable for this analysis.')}</p>
      ) : (
        <>
          <dl className="kv">
            <dt>{t('Stored rules score')}</dt><dd>{data.rules_score}/100</dd>
            {data.confidence && <><dt>{t('Evidence confidence (not probability)')}</dt><dd>{t(confidenceNames[data.confidence])}</dd></>}
          </dl>
          {data.additional_score_layer && <p className="subtle">{t('The final score differs from the rules score; this explanation covers only the stored rules.')}</p>}
          <h4>{t('Selected evidence')}</h4>
          <p className="subtle">{t(data.basis === 'message_contribution' ? 'Signed marginal score changes, not additive.' : 'Rule strengths, not additive score changes.')}</p>
          {data.signals.length === 0 ? <p>{t('No eligible scored evidence was stored.')}</p> : (
            <ul>
              {data.signals.map(signal => (
                <li key={signal.code}>
                  <strong>{lang === 'ar' ? signal.title_ar : signal.title}</strong>{' '}
                  <bdi>{data.basis === 'message_contribution' && signal.points > 0 ? '+' : ''}{signal.points}</bdi>
                  <p className="subtle">{lang === 'ar' ? signal.description_ar : signal.description}</p>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      <h4>{t('Suggested investigation steps')}</h4>
      <ul>{data.steps.map(step => <li key={step}>{t(stepNames[step])}</li>)}</ul>
      <h4>{t('Human review status')}</h4>
      <p>{t(comparisons[data.comparison])}</p>
      <p className="subtle">{t('Review feedback is not ground truth or training consent.')}</p>
    </section>
  )
}
