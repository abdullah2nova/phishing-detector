import { Link } from 'react-router-dom'
import { useI18n } from '../../i18n/i18n'
import { Icon } from '../ui/Icon'

export function Brand() {
  const { t } = useI18n()
  return (
    <Link to="/" className="brand" aria-label={t('Phishing Guard home')}>
      <span className="brand__mark" aria-hidden="true">
        <Icon name="shield-check" size={19} />
      </span>
      <span>
        <span className="brand__name">Phishing Guard</span>
        <span className="brand__tag">{t('Threat analysis console')}</span>
      </span>
    </Link>
  )
}
