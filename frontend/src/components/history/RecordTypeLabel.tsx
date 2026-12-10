import type { RecordType } from '../../types/api'
import { Icon } from '../ui/Icon'

export function RecordTypeLabel({ type }: { type: RecordType }) {
  return (
    <span className="type-label">
      <Icon name={type === 'url' ? 'link' : 'message'} size={14} />
      {type === 'url' ? 'URL scan' : 'Message'}
    </span>
  )
}
