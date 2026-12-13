import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { MessageAnalysisDetails } from '../components/analysis/MessageAnalysisDetails'
import { UrlFindingDetails } from '../components/analysis/UrlFindingDetails'
import { RiskDistributionBar } from '../components/charts/RiskDistributionBar'
import { RiskBadge } from '../components/ui/RiskBadge'
import { UntrustedText } from '../components/ui/UntrustedText'
import { intelligenceMessage, lowRiskMessage, messageAnalysis, urlFinding } from './fixtures'

describe('RiskBadge', () => {
  it('conveys risk with text, not color alone', () => {
    render(<RiskBadge level="HIGH" />)
    expect(screen.getByText('High risk')).toBeInTheDocument()
  })
})

describe('UntrustedText', () => {
  it('renders markup as inert text', () => {
    const payload = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
    const { container } = render(<UntrustedText text={payload} />)
    expect(container.querySelector('img')).toBeNull()
    expect(container.querySelector('script')).toBeNull()
    expect(screen.getByText(payload)).toBeInTheDocument()
  })

  it('warns about text-direction tricks', () => {
    render(<UntrustedText text={'invoice‮fdp.exe'} />)
    expect(screen.getByText(/text-direction control characters/)).toBeInTheDocument()
  })
})

describe('UrlFindingDetails', () => {
  it('never renders the analyzed URL as a link', () => {
    const { container } = render(<UrlFindingDetails finding={urlFinding} />)
    expect(container.querySelector('a')).toBeNull()
    expect(screen.getAllByText('http://paypa1.com/login').length).toBeGreaterThan(0)
  })

  it('separates scored indicators from unscored context', () => {
    render(<UrlFindingDetails finding={urlFinding} />)
    expect(screen.getByText('Scored indicators (1)')).toBeInTheDocument()
    expect(screen.getByText('Context (not scored)')).toBeInTheDocument()
    expect(screen.getByText('+35')).toBeInTheDocument()
  })
})

describe('MessageAnalysisDetails', () => {
  it('never presents a low score as safe', () => {
    render(<MessageAnalysisDetails result={lowRiskMessage} />)
    expect(screen.getByText(/not a guarantee that the content is safe/)).toBeInTheDocument()
    expect(screen.getByText('Low risk')).toBeInTheDocument()
    expect(screen.queryByText(/^safe$/i)).toBeNull()
  })

  it('explains that the AI layer is not configured instead of hiding it', () => {
    render(<MessageAnalysisDetails result={messageAnalysis} />)
    expect(screen.getByText(/AI layer is not configured on this server/)).toBeInTheDocument()
  })

  it('shows AI failures distinctly from absence', () => {
    render(
      <MessageAnalysisDetails
        result={{
          ...messageAnalysis,
          ai: { score: 0, level: 'LOW', confidence: 'low', summary: '', red_flags: [], error: 'AI analysis is temporarily unavailable.' },
        }}
      />,
    )
    expect(screen.getByText('AI analysis unavailable.')).toBeInTheDocument()
  })

  it('exposes the score as an accessible meter', () => {
    render(<MessageAnalysisDetails result={messageAnalysis} />)
    const meter = screen.getByRole('meter', { name: 'Overall message risk score' })
    expect(meter).toHaveAttribute('aria-valuenow', '65')
  })
})

describe('MessageAnalysisDetails with the evidence assessment', () => {
  it('shows the four-level assessment, its method and the combined score', () => {
    render(<MessageAnalysisDetails result={intelligenceMessage} />)
    // The level badge, and the note under the combined-evidence layer.
    expect(screen.getAllByText('Critical risk')).toHaveLength(2)
    expect(screen.getByText('Score by layer — the overall score is the combined evidence assessment')).toBeInTheDocument()
    expect(screen.getByText('Combined evidence')).toBeInTheDocument()
    expect(screen.getByText(/No link was visited, no network lookup was made and no AI was used/)).toBeInTheDocument()
    expect(screen.getByText(/not confirmation that the message is malicious/)).toBeInTheDocument()
    expect(screen.getByText(/how much evidence there is, not a probability/)).toBeInTheDocument()
    expect(screen.queryByText(/completely safe/i)).toBeNull()
  })

  it('lists each finding with its exact evidence as text and its contribution', () => {
    const { container } = render(<MessageAnalysisDetails result={intelligenceMessage} />)
    const breakdown = screen.getByRole('region', { name: 'Evidence breakdown' })
    expect(within(breakdown).getByText('Link imitates the organisation named')).toBeInTheDocument()
    expect(within(breakdown).getByText('Al Rajhi Bank → example.com')).toBeInTheDocument()
    expect(within(breakdown).getByText('+8')).toBeInTheDocument()
    // The brand-in-subdomain finding shares its group with the stronger imitation finding.
    expect(within(breakdown).getByText('Covered by a stronger finding')).toBeInTheDocument()
    // Evidence comes from the analyzed message: never a live link.
    expect(container.querySelector('a')).toBeNull()
  })

  it('explains what the message asks for and how its link relates to the sender', () => {
    render(<MessageAnalysisDetails result={intelligenceMessage} />)
    expect(screen.getByText('Get a one-time code, password, or card or bank details')).toBeInTheDocument()
    const asks = screen.getByRole('list', { name: 'Requested actions' })
    expect(within(asks).getByText('Verify now and send the OTP')).toBeInTheDocument()
    expect(screen.getByText('Imitates the organisation the message speaks for')).toBeInTheDocument()
    expect(
      screen.getByText('Do not send or type codes, passwords or card details. No bank or authority asks for them by message or phone.'),
    ).toBeInTheDocument()
  })

  it('keeps the earlier explanation for records stored before the assessment existed', () => {
    render(<MessageAnalysisDetails result={messageAnalysis} />)
    expect(screen.getByText('Score by layer — the overall score is the highest layer')).toBeInTheDocument()
    expect(screen.queryByText('Evidence assessment')).toBeNull()
  })

  it('shows the domain split and the brand relation of a link', () => {
    render(<UrlFindingDetails finding={intelligenceMessage.urls[0]} />)
    expect(screen.getByText('Registrable domain')).toBeInTheDocument()
    expect(screen.getAllByText('example.com').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Imitates Al Rajhi Bank: name placed in front of another domain').length).toBeGreaterThan(0)
  })
})

describe('RiskDistributionBar', () => {
  it('describes the distribution for assistive technology', () => {
    render(<RiskDistributionBar counts={{ HIGH: 1, LOW: 3 }} />)
    expect(screen.getByRole('img', { name: /High risk 1 \(25%\)/ })).toBeInTheDocument()
  })

  it('renders an explicit empty state rather than fake segments', () => {
    render(<RiskDistributionBar counts={{}} />)
    expect(screen.getByRole('img', { name: /no analyses recorded/ })).toBeInTheDocument()
  })
})
