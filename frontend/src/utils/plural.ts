import { countLabel, type Translate } from '../i18n/i18n'

/** "1 message", "2 messages". English only; translated text uses countLabel (i18n). */
export function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return count === 1 ? singular : pluralForm
}

/** "1 message · 2 URL scans", in the interface language. */
export function formatTypeCounts(messages: number, urls: number, format: (value: number) => string, t: Translate): string {
  return `${countLabel(t, messages, '{count} message', '{count} messages', format(messages))} · ${countLabel(
    t,
    urls,
    '{count} URL scan',
    '{count} URL scans',
    format(urls),
  )}`
}
