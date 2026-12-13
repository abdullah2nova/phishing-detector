import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { MessageAnalysisDetails } from '../components/analysis/MessageAnalysisDetails'
import { UrlFindingDetails } from '../components/analysis/UrlFindingDetails'
import { RiskDistributionBar } from '../components/charts/RiskDistributionBar'
import { RiskBadge } from '../components/ui/RiskBadge'
import { UntrustedText } from '../components/ui/UntrustedText'
import { lowRiskMessage, messageAnalysis, urlFinding } from './fixtures'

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
