import { describe, expect, it } from 'vitest'

// Stylesheets as text. Logical properties (padding-inline-end, inset-inline-start)
// mirror by themselves in Arabic; a background drawn at a physical edge does not.
const STYLES = import.meta.glob('../styles/*.css', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>

type Rule = { selector: string; body: string }

function rules(css: string): Rule[] {
  const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '')
  const found: Rule[] = []
  for (const match of withoutComments.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    found.push({ selector: match[1].trim(), body: match[2] })
  }
  return found
}

const ALL_RULES = Object.values(STYLES).flatMap(rules)

describe('signal rows', () => {
  it('keep the severity badge at its own height instead of stretching it to the row', () => {
    const rule = ALL_RULES.find((candidate) => candidate.selector === '.signal > .badge')
    expect(rule?.body).toMatch(/align-self\s*:\s*start/)
  })
})

describe('right-to-left stylesheet rules', () => {
  it('reads the stylesheets', () => {
    expect(Object.keys(STYLES).length).toBeGreaterThan(0)
    expect(ALL_RULES.length).toBeGreaterThan(50)
  })

  it('mirrors every background anchored to the right edge for Arabic', () => {
    const anchoredRight = ALL_RULES.filter(
      (rule) =>
        !rule.selector.includes("[dir='rtl']") &&
        /background-position\s*:[^;]*(calc\(100%|\bright\b)/.test(rule.body),
    )
    expect(anchoredRight.map((rule) => rule.selector)).toContain('.select')

    for (const rule of anchoredRight) {
      const mirrored = ALL_RULES.some(
        (other) =>
          other.selector.split(',').some((part) => part.trim() === `[dir='rtl'] ${rule.selector}`) &&
          /background-position\s*:/.test(other.body),
      )
      expect(mirrored, `${rule.selector} needs a [dir='rtl'] background-position`).toBe(true)
    }
  })
})
