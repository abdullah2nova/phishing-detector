import { usePreferences } from '../../app/preferences'
import { formatDateTime, formatRelativeTime } from '../../utils/format'

/** Timestamp honoring the user's local/UTC preference, with the exact value on hover. */
export function Timestamp({ iso, relative = false }: { iso: string; relative?: boolean }) {
  const { preferences } = usePreferences()
  const absolute = formatDateTime(iso, preferences.timeDisplay)
  return (
    <time dateTime={iso} title={absolute}>
      {relative ? formatRelativeTime(iso) : absolute}
    </time>
  )
}
