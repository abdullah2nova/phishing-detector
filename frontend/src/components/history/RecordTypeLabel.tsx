import { useI18n } from '../../i18n/i18n'
import type { RecordType } from '../../types/api'
import { Icon } from '../ui/Icon'

export function RecordTypeLabel({ type }: { type: RecordType }) {
  const { t } = useI18n()
  return (
    <span className="type-label">
      <Icon name={type === 'url' ? 'link' : 'message'} size={14} />
      {type === 'url' ? t('URL scan') : t('Message')}
    </span>
  )
}
