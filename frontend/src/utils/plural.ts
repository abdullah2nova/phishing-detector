/** "1 message", "2 messages". English-only, matching the UI language. */
export function plural(count: number, singular: string, pluralForm = `${singular}s`): string {
  return count === 1 ? singular : pluralForm
}

/** "1 message · 2 URL scans" */
export function formatTypeCounts(messages: number, urls: number, format: (value: number) => string): string {
  return `${format(messages)} ${plural(messages, 'message')} · ${format(urls)} ${plural(urls, 'URL scan')}`
}
