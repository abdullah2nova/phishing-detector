import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { PREFERENCES_STORAGE_KEY } from '../app/preferences'
import { signedOutSession } from './authFixtures'
import { intelligenceMessage, messageAnalysis, statsFixture } from './fixtures'
import { errorResponse, jsonResponse, mockApi, SAMPLES_RESPONSE } from './http'
import { renderApp } from './render'

const emptyHistory = { count: 0, total: 0, offset: 0, limit: 25, results: [] }

function storePreferences(preferences: Record<string, unknown>) {
  window.localStorage.setItem(PREFERENCES_STORAGE_KEY, JSON.stringify(preferences))
}

describe('language and direction', () => {
  it('renders the interface in Arabic, right to left, when Arabic is chosen', async () => {
    storePreferences({ language: 'ar' })
    mockApi({ '/api/stats': () => jsonResponse(statsFixture()), '/api/history': () => jsonResponse(emptyHistory) })
    renderApp('/')
    await waitFor(() => expect(document.documentElement).toHaveAttribute('dir', 'rtl'))
    expect(document.documentElement).toHaveAttribute('lang', 'ar')
    const nav = screen.getByRole('navigation', { name: 'التنقل الرئيسي' })
    expect(within(nav).getByRole('link', { name: 'محلل الرسائل' })).toBeInTheDocument()
    expect(await screen.findByText('إجمالي التحليلات')).toBeInTheDocument()
    // Counts avoid Arabic number agreement and keep Latin digits.
    expect(screen.getByText('الرسائل: 5 · فحوص الروابط: 2')).toBeInTheDocument()
  })

  it('switches language and theme from Settings and remembers them', async () => {
    mockApi({ '/api/stats': () => jsonResponse(statsFixture()) })
    renderApp('/settings')
    expect(document.documentElement).toHaveAttribute('dir', 'ltr')

    await userEvent.click(screen.getByRole('radio', { name: 'Light' }))
    await waitFor(() => expect(document.documentElement).toHaveAttribute('data-theme', 'light'))

    await userEvent.click(screen.getByRole('radio', { name: 'العربية' }))
    await waitFor(() => expect(document.documentElement).toHaveAttribute('dir', 'rtl'))
    expect(screen.getByRole('heading', { name: 'الإعدادات', level: 1 })).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: 'فاتح' })).toHaveAttribute('aria-checked', 'true')

    const stored = JSON.parse(window.localStorage.getItem(PREFERENCES_STORAGE_KEY) ?? '{}')
    expect(stored).toMatchObject({ language: 'ar', theme: 'light' })
  })

  it('shows analysis explanations in Arabic from the result codes', async () => {
    storePreferences({ language: 'ar' })
    const result = {
      ...messageAnalysis,
      language: 'ar',
      patterns: {
        ...messageAnalysis.patterns,
        categories: [
          {
            code: 'urgency',
            name: 'Urgency tactics',
            weight: 20,
            terms: ['فورا'],
            explanation: 'It pressures the reader to act quickly.',
          },
        ],
      },
      recommendation_codes: ['never_share_codes'],
      recommendations: ['Never share passwords, passcodes, or one-time codes.'],
    }
    mockApi({ '/api/analyze': () => jsonResponse(result) })
    renderApp('/analyze')
    await userEvent.type(screen.getByLabelText('محتوى الرسالة'), 'حدث بياناتك فورا')
    await userEvent.click(screen.getByRole('button', { name: 'تحليل الرسالة' }))
    expect(await screen.findByText('أساليب الاستعجال')).toBeInTheDocument()
    // Once as the summary explanation and once under the category.
    expect(screen.getAllByText('تضغط على القارئ ليتصرف بسرعة.').length).toBeGreaterThan(0)
    expect(screen.getByText('لا تشارك أبدًا كلمات المرور أو الرموز السرية أو رموز التحقق لمرة واحدة.')).toBeInTheDocument()
    // Matched terms come from the analyzed text and are shown as received.
    expect(screen.getAllByText('فورا').length).toBeGreaterThan(0)
  })
})

describe('Arabic evidence assessment', () => {
  it('shows the engine statement, findings and advice in Arabic', async () => {
    storePreferences({ language: 'ar' })
    mockApi({ '/api/analyze': () => jsonResponse(intelligenceMessage) })
    renderApp('/analyze')
    await userEvent.type(screen.getByLabelText('محتوى الرسالة'), 'رسالة تجريبية')
    await userEvent.click(screen.getByRole('button', { name: 'تحليل الرسالة' }))
    expect(await screen.findByText('تقييم الأدلة')).toBeInTheDocument()
    expect(screen.getAllByText('خطورة حرجة').length).toBeGreaterThan(0)
    expect(screen.getByText(/وليست تأكيدًا أن الرسالة خبيثة/)).toBeInTheDocument()
    expect(screen.getByText('الرابط يقلّد الجهة المذكورة')).toBeInTheDocument()
    expect(screen.getByText('يقلّد الجهة التي تتحدث الرسالة باسمها')).toBeInTheDocument()
    expect(
      screen.getByText('لا ترسل ولا تكتب أي رمز أو كلمة مرور أو بيانات بطاقة. لا يطلبها أي بنك أو جهة رسمية عبر الرسائل أو الهاتف.'),
    ).toBeInTheDocument()
    // The exact evidence is shown as received, not translated.
    expect(screen.getByText('Al Rajhi Bank → example.com')).toBeInTheDocument()
  })
})

describe('Arabic sign-in', () => {
  it('shows the sign-in form, its checks and server errors in Arabic', async () => {
    storePreferences({ language: 'ar' })
    mockApi({
      '/api/auth/session': () => signedOutSession(),
      '/api/auth/login': () => errorResponse(401, 'INVALID_CREDENTIALS', 'Email or password is incorrect.'),
    })
    renderApp('/login', { status: 'loading' })
    const submit = await screen.findByRole('button', { name: 'تسجيل الدخول' })
    expect(document.documentElement).toHaveAttribute('dir', 'rtl')
    await userEvent.click(submit)
    expect(screen.getByText('أدخل بريدك الإلكتروني.')).toBeInTheDocument()
    expect(screen.getByText('أدخل كلمة المرور.')).toBeInTheDocument()

    await userEvent.type(screen.getByLabelText('البريد الإلكتروني'), 'nobody@example.com')
    await userEvent.type(screen.getByLabelText('كلمة المرور'), 'wrong password here')
    await userEvent.click(submit)
    expect(await screen.findByRole('alert')).toHaveTextContent('البريد الإلكتروني أو كلمة المرور غير صحيحة.')
  })
})

describe('synthetic samples', () => {
  it('loads a sample into the analyzer and labels it as synthetic, not as a result', async () => {
    const fetchMock = mockApi({ '/api/analyze': () => jsonResponse(messageAnalysis) })
    renderApp('/analyze')
    const picker = await screen.findByLabelText('Load a synthetic sample')
    await waitFor(() => expect(picker).toBeEnabled())
    const sample = SAMPLES_RESPONSE.samples[0]
    await userEvent.selectOptions(picker, sample.id)
    expect(screen.getByLabelText('Message content')).toHaveValue(sample.text)
    expect(screen.getByText(/Synthetic sample: Test phishing sample/)).toBeInTheDocument()
    expect(screen.getByText(/computed live by the engine and is not the label/)).toBeInTheDocument()
    // Loading a sample does not analyze it; only the button does, through the normal endpoint.
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes('/api/analyze'))).toBe(false)
    await userEvent.click(screen.getByRole('button', { name: 'Analyze message' }))
    await screen.findByText('Analysis result')
    expect(fetchMock.mock.calls.some(([input]) => String(input).includes('/api/analyze'))).toBe(true)
  })

  it('offers only URL samples in the scanner', async () => {
    mockApi({ '/api/history': () => jsonResponse(emptyHistory) })
    renderApp('/scan')
    const picker = await screen.findByLabelText('Load a synthetic sample')
    await waitFor(() => expect(picker).toBeEnabled())
    const options = within(picker).getAllByRole('option').map((option) => option.textContent)
    expect(options).toContain('Test URL sample')
    expect(options).not.toContain('Test phishing sample')
    await userEvent.selectOptions(picker, 'url-test')
    expect(screen.getByLabelText('URL or hostname')).toHaveValue('https://absher-update.example/login')
  })

  it('marks history records whose text is a synthetic sample', async () => {
    const sampleRecord = { ...messageAnalysis, id: 'a-sample', message: SAMPLES_RESPONSE.samples[0].text }
    const otherRecord = { ...messageAnalysis, id: 'a-real' }
    mockApi({
      '/api/history': () =>
        jsonResponse({ count: 2, total: 2, offset: 0, limit: 25, results: [sampleRecord, otherRecord] }),
    })
    renderApp('/history')
    expect(await screen.findByText('Synthetic sample')).toBeInTheDocument()
    expect(screen.getAllByText('Synthetic sample')).toHaveLength(1)
  })
})
