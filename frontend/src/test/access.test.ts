import { describe, expect, it } from 'vitest'
import { pageTitle } from '../components/layout/navigation'
import { describeUserAgent, initialsOf, safeReturnPath, tokenFromFragment } from '../utils/access'
import { checkEmail, checkNewPassword } from '../utils/validation'
import { LINK_TOKEN } from './authFixtures'

describe('safeReturnPath', () => {
  it('keeps same-app paths, including their query', () => {
    expect(safeReturnPath('/history?type=url&level=HIGH')).toBe('/history?type=url&level=HIGH')
    expect(safeReturnPath('/admin/users')).toBe('/admin/users')
  })

  it('refuses anything that could leave the origin', () => {
    for (const hostile of ['//evil.example', '/\\evil.example', 'https://evil.example', 'javascript:alert(1)', '', null, 42]) {
      expect(safeReturnPath(hostile)).toBe('/')
    }
  })

  it('never returns to a sign-in page', () => {
    expect(safeReturnPath('/login')).toBe('/')
    expect(safeReturnPath('/reset-password?x=1')).toBe('/')
  })
})

describe('tokenFromFragment', () => {
  it('reads a well-formed token and ignores everything else', () => {
    expect(tokenFromFragment(`#token=${LINK_TOKEN}`)).toBe(LINK_TOKEN)
    expect(tokenFromFragment('#token=short')).toBeNull()
    expect(tokenFromFragment('#token=<script>alert(1)</script>xxxxxxxxxxxxxxxxxxxxxxxxx')).toBeNull()
    expect(tokenFromFragment('')).toBeNull()
  })
})

describe('account form checks', () => {
  it('counts password length in characters, as the server does', () => {
    expect(checkNewPassword('كلمةمرورطويل', 'كلمةمرورطويل', 12)).toEqual({})
    // Six emoji are twelve UTF-16 units but only six characters, so they are too short.
    expect(checkNewPassword('🔐🔐🔐🔐🔐🔐', '🔐🔐🔐🔐🔐🔐', 12).password).toBe('Use at least 12 characters.')
    expect(checkNewPassword('long enough passphrase', 'different', 12).confirmation).toBe("The passwords don't match.")
  })

  it('shape-checks emails loosely and leaves the decision to the server', () => {
    expect(checkEmail(' analyst@example.com ')).toBeNull()
    expect(checkEmail('')).toBe('Enter your email address.')
    expect(checkEmail('not-an-email')).toBe('Enter a valid email address.')
  })
})

describe('display helpers', () => {
  it('summarizes user agents without trusting them', () => {
    expect(describeUserAgent('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0')).toBe(
      'Firefox on Windows',
    )
    expect(describeUserAgent('curl/8.9.1')).toBe('curl')
    expect(describeUserAgent(null)).toBe('Unknown device')
  })

  it('builds initials from names and emails, Arabic included', () => {
    expect(initialsOf('Layla Haddad')).toBe('LH')
    expect(initialsOf('ليلى حداد')).toBe('لح')
    expect(initialsOf('j.doe@example.com')).toBe('JD')
  })

  it('titles nested pages by their most specific navigation entry', () => {
    expect(pageTitle('/account/sessions')).toBe('Sessions')
    expect(pageTitle('/account')).toBe('Profile')
    expect(pageTitle('/admin/users')).toBe('User Management')
    expect(pageTitle('/')).toBe('Dashboard')
    expect(pageTitle('/accounting')).toBeNull()
  })
})
