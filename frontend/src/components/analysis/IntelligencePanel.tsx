import { useI18n } from '../../i18n/i18n'
import { CATEGORY_LABEL, CONSISTENCY_LABEL, descriptionOf, INTEL_LEVEL, INTEL_SEVERITY, pick, titleOf } from '../../i18n/intelText'
import type { Intelligence, IntelEvidence, IntelLevel, IntelSeverity } from '../../types/api'
import { formatNumber } from '../../utils/format'
import { Icon } from '../ui/Icon'

export function IntelLevelBadge({ level, size = 'md' }: { level: IntelLevel; size?: 'md' | 'lg' }) {
  const { t } = useI18n()
  const meta = INTEL_LEVEL[level] ?? INTEL_LEVEL.LOW
  return (
    <span className={`badge badge--${meta.tone}${size === 'lg' ? ' badge--lg' : ''}`}>
      <Icon name={meta.icon} size={size === 'lg' ? 15 : 13} />
      {t(meta.label)}
    </span>
  )
}

function SeverityTag({ severity }: { severity: IntelSeverity }) {
  const { t } = useI18n()
  const meta = INTEL_SEVERITY[severity] ?? INTEL_SEVERITY.info
  const icon = meta.tone === 'high' ? 'shield-alert' : meta.tone === 'medium' ? 'alert' : 'info'
  return (
    <span className={`badge badge--${meta.tone}`}>
      <Icon name={icon} size={13} />
      {t(meta.label)}
    </span>
  )
}

function EvidenceRow({ item }: { item: IntelEvidence }) {
  const { t, lang } = useI18n()
  const points = item.contribution
  return (
    <li className="signal">
      <SeverityTag severity={item.severity} />
      <div>
        <p className="signal__title">{titleOf(item, lang)}</p>
        <p className="signal__description">{descriptionOf(item, lang)}</p>
        <p className="signal__evidence">
          {t('Evidence:')} <code dir="auto">{item.evidence}</code> · {t(CATEGORY_LABEL[item.category] ?? item.category)}
          {item.polarity === 'mitigating' && <> · {t('Mitigating')}</>}
        </p>
      </div>
      <div className="signal__weight">
        {points !== 0 ? (
          <>
            <strong>{points > 0 ? `+${formatNumber(points)}` : `−${formatNumber(Math.abs(points))}`}</strong>
            {t('points')}
          </>
        ) : (
          <span>
            {!item.counted
              ? t('Covered by a stronger finding')
              : item.severity === 'info'
                ? t('Context only')
                : t('Under 1 point')}
          </span>
        )}
      </div>
    </li>
  )
}

/** The deterministic engine's assessment: level, confidence, what the message wants, and the evidence. */
export function IntelligencePanel({ intel }: { intel: Intelligence }) {
  const { t, lang } = useI18n()
  const understanding = intel.understanding
  const goals = understanding.goals.filter((goal) => goal.code !== 'none')

  return (
    <div className="stack">
      <section aria-label={t('Evidence assessment')}>
        <h3 className="section-title">{t('Evidence assessment')}</h3>
        <div className="row">
          <IntelLevelBadge level={intel.level} />
          <strong className="tabular">{t('Score {score} of 100', { score: formatNumber(intel.score) })}</strong>
        </div>
        <p className="subtle">{t('Method: deterministic local rules. No link was visited, no network lookup was made and no AI was used.')}</p>
      </section>

      <section aria-label={t('What the message asks for')}>
        <h3 className="section-title">{t('What the message asks for')}</h3>
        <dl className="kv">
          <dt>{t('Apparent goal')}</dt>
          <dd>{(goals.length > 0 ? goals : understanding.goals).map((goal) => pick(goal, lang)).join(lang === 'ar' ? '، ' : ', ') || '—'}</dd>
          {understanding.claims.length > 0 && (
            <>
              <dt>{t('Speaks for')}</dt>
              <dd>
                <ul className="chip-list">
                  {understanding.claims.map((claim, index) => (
                    <li key={`${claim.kind}-${index}`} className="chip" dir="auto">
                      {(lang === 'ar' ? claim.brand_name_ar : claim.brand_name) ?? claim.text}
                      {claim.as_sender && <> · {t('opens the message')}</>}
                    </li>
                  ))}
                </ul>
              </dd>
            </>
          )}
        </dl>
        {understanding.requested_actions.length > 0 && (
          <ul className="signal-list" aria-label={t('Requested actions')}>
            {understanding.requested_actions.map((action, index) => (
              <li key={`${action.code}-${index}`} className="signal" style={{ gridTemplateColumns: 'auto minmax(0,1fr)' }}>
                <Icon name="alert" size={16} />
                <div>
                  <p className="signal__title">{titleOf(action, lang)}</p>
                  <p className="signal__evidence">
                    {t('Evidence:')} <code dir="auto">{action.text}</code>
                  </p>
                </div>
              </li>
            ))}
          </ul>
        )}
        {understanding.techniques.length > 0 && (
          <>
            <p className="subtle">{t('Pressure techniques')}</p>
            <ul className="chip-list">
              {understanding.techniques.map((technique) => (
                <li key={technique.code} className="chip" dir="auto" title={technique.text}>
                  {titleOf(technique, lang)}
                </li>
              ))}
            </ul>
          </>
        )}
        {understanding.protective_advice && <p className="subtle">{t('It gives protective advice, such as not sharing codes.')}</p>}
        {understanding.awareness_content && <p className="subtle">{t('It reads as security-awareness content.')}</p>}
      </section>

      <section aria-label={t('Evidence breakdown')}>
        <h3 className="section-title">{t('Evidence breakdown')}</h3>
        {intel.evidence.length > 0 ? (
          <ul className="signal-list">
            {intel.evidence.map((item, index) => (
              <EvidenceRow key={`${item.code}-${index}`} item={item} />
            ))}
          </ul>
        ) : (
          <p className="empty-hint">{t('No findings in the available content.')}</p>
        )}
      </section>

      {intel.urls.length > 0 && (
        <section aria-label={t('Links and the claimed sender')}>
          <h3 className="section-title">{t('Links and the claimed sender')}</h3>
          <dl className="kv">
            {intel.urls.map((link, index) => (
              <div key={`${link.url}-${index}`} style={{ display: 'contents' }}>
                <dt className="url-text" dir="ltr">
                  {link.registrable_domain ?? link.hostname}
                </dt>
                <dd>{t(CONSISTENCY_LABEL[link.consistency] ?? link.consistency)}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}
    </div>
  )
}
