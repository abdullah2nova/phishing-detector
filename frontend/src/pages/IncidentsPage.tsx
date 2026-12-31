import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useAuth } from '../app/auth'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Notice } from '../components/ui/Notice'
import { IncidentInvestigation, type Investigation } from './IncidentInvestigation'
import { SocPerformanceReport } from './SocPerformanceReport'
import type { SocReport } from '../utils/socReport'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, LoadingState } from '../components/ui/StateViews'
import { useApiQuery } from '../hooks/useApiQuery'
import { msg, useI18n } from '../i18n/i18n'
import { apiRequest } from '../services/api/client'
import { toApiError, type ApiError } from '../services/api/errors'

type Status = 'open' | 'in_review' | 'closed'
type Resolution = 'phishing' | 'benign' | 'inconclusive'
type Scope = 'mine' | 'queue' | 'assigned' | 'all'
type Action = 'claim' | 'release' | 'close'
type Risk = 'LOW' | 'MEDIUM' | 'HIGH'
type Order = 'priority' | 'updated'

interface Incident {
  id: string
  analysis_id: string | null
  is_mine: boolean
  assigned_to_me: boolean
  analysis_type: 'message' | 'url'
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH'
  score: number
  status: Status
  resolution: Resolution | null
  version: number
  updated_at: string
}
interface IncidentEvent {
  version: number
  actor_is_me: boolean
  action: 'created' | 'claimed' | 'released' | 'closed'
  resolution: Resolution | null
  occurred_at: string
}
interface Detail extends Incident {
  investigation: Investigation
  events: IncidentEvent[]
  events_truncated: boolean
}
interface IncidentPage {
  results: Incident[]
  has_more: boolean
}

const statusNames = { open: msg('Open incident'), in_review: msg('In review'), closed: msg('Closed incident') }
const resolutionNames = {
  phishing: msg('Confirmed phishing'), benign: msg('Benign'), inconclusive: msg('Inconclusive'),
}
const eventNames = {
  created: msg('Incident created'), claimed: msg('Incident claimed'), released: msg('Incident released'),
  closed: msg('Incident closed'),
}
const riskNames = { LOW: msg('Low'), MEDIUM: msg('Medium'), HIGH: msg('High') }
const pageSize = 25

export function IncidentsPage() {
  const auth = useAuth()
  const { t, lang } = useI18n()
  const [params, setParams] = useSearchParams()
  const analysis = params.get('analysis')
  const enabled = Boolean(auth.config?.soc_enabled && auth.can('incident:read'))
  const triage = auth.can('incident:triage')
  const admin = auth.can('users:read')
  const [scope, setScope] = useState<Scope>('mine')
  const [offset, setOffset] = useState(0)
  const [status, setStatus] = useState<Status | ''>('')
  const [risk, setRisk] = useState<Risk | ''>('')
  const [order, setOrder] = useState<Order>('priority')
  const [days, setDays] = useState(30)
  const [selected, setSelected] = useState<string | null>(null)
  const [resolution, setResolution] = useState<Resolution>('inconclusive')
  const [busy, setBusy] = useState(false)
  const [mutationError, setMutationError] = useState<ApiError>()
  const [confirmation, setConfirmation] = useState(false)

  const effectiveScope = (scope === 'all' && !admin) || (!triage && scope !== 'mine') ? 'mine' : scope
  const list = useApiQuery<IncidentPage>(enabled ? JSON.stringify([auth.user?.id, effectiveScope, offset, status, risk, order]) : null,
    (signal) => apiRequest('/api/incidents', { query: { scope: effectiveScope, offset, limit: pageSize, status, risk, order }, signal }))
  const report = useApiQuery<SocReport>(enabled ? JSON.stringify([auth.user?.id, effectiveScope, days]) : null,
    (signal) => apiRequest('/api/incidents/report', { query: { scope: effectiveScope, days }, signal }))
  const detail = useApiQuery<Detail>(enabled && selected ? `${auth.user?.id}:${selected}` : null,
    (signal) => apiRequest(`/api/incidents/${encodeURIComponent(selected ?? '')}`, { signal }))
  const item = !detail.isLoading && !detail.error && detail.data?.id === selected ? detail.data : undefined

  function changeScope(next: Scope) {
    setScope(next)
    setOffset(0)
    setSelected(null)
    setConfirmation(false)
    setMutationError(undefined)
  }
  function refresh() {
    list.reload()
    detail.reload()
    report.reload()
  }
  async function create() {
    if (!analysis || busy) return
    setBusy(true)
    setMutationError(undefined)
    try {
      const created = await apiRequest<Incident>('/api/incidents', { method: 'POST', body: { analysis_id: analysis } })
      changeScope('mine')
      setStatus('')
      setRisk('')
      setSelected(created.id)
      setParams({}, { replace: true })
      refresh()
    } catch (error) {
      setMutationError(toApiError(error))
    } finally {
      setBusy(false)
    }
  }
  async function act(action: Action) {
    if (!item || busy) return
    setBusy(true)
    setMutationError(undefined)
    setConfirmation(false)
    try {
      await apiRequest(`/api/incidents/${encodeURIComponent(item.id)}/transition`, {
        method: 'POST',
        body: { action, version: item.version, ...(action === 'close' ? { resolution } : {}) },
      })
      if (action === 'claim') {
        changeScope('assigned')
        setStatus('')
        setRisk('')
        setSelected(item.id)
      }
      refresh()
    } catch (error) {
      setMutationError(toApiError(error))
      refresh()
    } finally {
      setBusy(false)
    }
  }
  const date = (value: string) => new Date(value).toLocaleString(lang === 'ar' ? 'ar-SA' : 'en-GB', {
    dateStyle: 'medium', timeStyle: 'short',
  })

  if (!enabled) return <EmptyState title={t('SOC workflow is not enabled')} action={<Link to="/history">{t('Analysis History')}</Link>}/>

  return (
    <>
      <PageHeader title={t('Security Incidents')} description={t('Escalate analyses, triage incidents and record review decisions.')}
        actions={<Button onClick={refresh} disabled={busy}>{t('Refresh')}</Button>} />
      <div className="stack">
        <Notice tone="info">{t('Only analysis metadata is shared with analysts. Original messages and URLs remain in history.')}</Notice>
        {analysis && auth.can('incident:create') && (
          <Card title={t('Escalate analysis')} actions={<Button variant="primary" loading={busy} onClick={create}>{t('Confirm escalation')}</Button>}>
            <p>{t('Create a SOC incident from this analysis. An existing incident will be opened instead of duplicated.')}</p>
            <code dir="ltr">{analysis}</code>
            <div className="row"><Link to="/history">{t('Cancel')}</Link></div>
          </Card>
        )}
        {mutationError && <ErrorState error={mutationError} />}
        <div className="row">
          <label>{t('Incident scope')}{' '}
            <select value={effectiveScope} disabled={busy} onChange={(event) => changeScope(event.target.value as Scope)}>
              <option value="mine">{t('Mine')}</option>
              {triage && <option value="queue">{t('Unassigned queue')}</option>}
              {triage && <option value="assigned">{t('Assigned to me')}</option>}
              {admin && <option value="all">{t('All incidents')}</option>}
            </select>
          </label>
        </div>
        <SocPerformanceReport query={report} days={days} onDaysChange={setDays} disabled={busy} />
        <div className="grid grid--main-side">
          <Card title={t('Incident register')}>
            <div className="row">
              <label>{t('Status')}{' '}
                <select value={status} disabled={busy} onChange={(event) => {
                  setStatus(event.target.value as Status | ''); setOffset(0); setSelected(null); setConfirmation(false)
                }}>
                  <option value="">{t('All')}</option>
                  {Object.entries(statusNames).map(([value, name]) => <option key={value} value={value}>{t(name)}</option>)}
                </select>
              </label>
              <label>{t('Risk level')}{' '}
                <select value={risk} disabled={busy} onChange={(event) => {
                  setRisk(event.target.value as Risk | ''); setOffset(0); setSelected(null); setConfirmation(false)
                }}>
                  <option value="">{t('All')}</option>
                  {Object.entries(riskNames).map(([value, name]) => <option key={value} value={value}>{t(name)}</option>)}
                </select>
              </label>
              <label>{t('Sort incidents')}{' '}
                <select value={order} disabled={busy} onChange={(event) => {
                  setOrder(event.target.value as Order); setOffset(0); setSelected(null); setConfirmation(false)
                }}>
                  <option value="priority">{t('Priority first')}</option>
                  <option value="updated">{t('Recently updated')}</option>
                </select>
              </label>
            </div>
            {list.error ? <ErrorState error={list.error} onRetry={list.reload} /> : list.isLoading || !list.data ?
              <LoadingState /> : list.data.results.length === 0 ? <EmptyState title={t('No incidents in this view')} /> : (
                <div className="stack stack--sm">
                  {list.data.results.map((incident) => (
                    <Button key={incident.id} disabled={busy} variant={selected === incident.id ? 'primary' : 'secondary'}
                      aria-pressed={selected === incident.id} onClick={() => { setSelected(incident.id); setConfirmation(false); setMutationError(undefined) }}>
                      <bdi>{incident.id.slice(0, 8)}</bdi> · {t(statusNames[incident.status])} · {t(riskNames[incident.risk_level])} · {incident.score}/100
                    </Button>
                  ))}
                </div>
              )}
            <div className="row">
              <Button disabled={busy || list.isLoading || offset === 0} onClick={() => setOffset(Math.max(0, offset - pageSize))}>{t('Previous')}</Button>
              <Button disabled={busy || list.isLoading || !list.data?.has_more} onClick={() => setOffset(offset + pageSize)}>{t('Next')}</Button>
            </div>
          </Card>
          <Card title={t('Incident details')}>
            {!selected ? <EmptyState title={t('Select an incident')} /> : detail.error ?
              <ErrorState error={detail.error} onRetry={detail.reload} /> : !item ? <LoadingState /> : (
                <div className="stack">
                  <code dir="ltr">{item.id}</code>
                  <dl>
                    <dt>{t('Status')}</dt><dd>{t(statusNames[item.status])}</dd>
                    <dt>{t('Risk level')}</dt><dd>{t(riskNames[item.risk_level])}</dd>
                    <dt>{t('Score')}</dt><dd>{item.score}/100</dd>
                    <dt>{t('Review decision')}</dt><dd>{item.resolution ? t(resolutionNames[item.resolution]) : '—'}</dd>
                  </dl>
                  <IncidentInvestigation data={item.investigation} />
                  {item.analysis_id && <Link to={`/history?id=${encodeURIComponent(item.analysis_id)}`}>{t('Analysis History')}</Link>}
                  {triage && item.status === 'open' && <Button variant="primary" loading={busy} onClick={() => void act('claim')}>{t('Claim incident')}</Button>}
                  {triage && item.status === 'in_review' && (item.assigned_to_me || admin) &&
                    <Button loading={busy} onClick={() => void act('release')}>{t('Release to queue')}</Button>}
                  {triage && item.status === 'in_review' && item.assigned_to_me && (
                    <div className="stack stack--sm">
                      <label>{t('Review decision')}{' '}
                        <select value={resolution} onChange={(event) => { setResolution(event.target.value as Resolution); setConfirmation(false) }} disabled={busy}>
                          {Object.entries(resolutionNames).map(([value, name]) => <option key={value} value={value}>{t(name)}</option>)}
                        </select>
                      </label>
                      {confirmation ? (
                        <>
                          <Notice tone="warning">{t('Closing records the final review decision. It does not modify the original detection result.')}</Notice>
                          <div className="row">
                            <Button variant="primary" loading={busy} onClick={() => void act('close')}>{t('Confirm closure')}</Button>
                            <Button disabled={busy} onClick={() => setConfirmation(false)}>{t('Cancel')}</Button>
                          </div>
                        </>
                      ) : <Button variant="primary" disabled={busy} onClick={() => setConfirmation(true)}>{t('Close incident')}</Button>}
                    </div>
                  )}
                  <h3>{t('Incident timeline')}</h3>
                  {item.events_truncated && <Notice>{t('Showing the latest 100 incident events.')}</Notice>}
                  <ol>
                    {item.events.map((event) => (
                      <li key={event.version}>
                        <strong>{t(eventNames[event.action])}</strong>{event.actor_is_me ? ` · ${t('You')}` : ''}
                        {event.resolution ? ` · ${t(resolutionNames[event.resolution])}` : ''}
                        <div><time dateTime={event.occurred_at}>{date(event.occurred_at)}</time></div>
                      </li>
                    ))}
                  </ol>
                </div>
              )}
          </Card>
        </div>
      </div>
    </>
  )
}
