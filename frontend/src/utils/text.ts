/**
 * Helpers for displaying untrusted text. All output is rendered by React as
 * text nodes; nothing here produces HTML.
 */

/** Collapse whitespace and truncate by code point (never splitting a surrogate pair). */
export function previewText(value: string, maxLength = 120): string {
  const collapsed = value.replace(/\s+/g, ' ').trim()
  const chars = Array.from(collapsed)
  return chars.length > maxLength ? `${chars.slice(0, maxLength - 1).join('')}…` : collapsed
}

/**
 * Bidirectional overrides and zero-width characters can make text render
 * differently from what it contains (e.g. reversed file extensions).
 */
const DECEPTIVE_FORMAT_CHARS = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/

export function containsDeceptiveFormatting(value: string): boolean {
  return DECEPTIVE_FORMAT_CHARS.test(value)
}

/**
 * Defang a URL for safe sharing in reports and tickets:
 * `https://evil.example/x` -> `hxxps://evil[.]example/x`.
 */
export function defangUrl(url: string): string {
  const match = /^([a-z][a-z0-9+.-]*):\/\//i.exec(url)
  const scheme = match ? match[1].replace(/^http/i, (found) => (found === 'HTTP' ? 'HXXP' : 'hxxp')) : ''
  const rest = match ? url.slice(match[0].length) : url
  const slash = rest.search(/[/?#]/)
  const authority = slash === -1 ? rest : rest.slice(0, slash)
  const tail = slash === -1 ? '' : rest.slice(slash)
  const defangedAuthority = authority.replace(/\./g, '[.]')
  return `${scheme ? `${scheme}://` : ''}${defangedAuthority}${tail}`
}
