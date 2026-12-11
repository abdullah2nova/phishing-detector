import { useId } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Button } from '../../components/ui/Button'
import { Card } from '../../components/ui/Card'
import { Notice } from '../../components/ui/Notice'
import { PageHeader } from '../../components/ui/PageHeader'
import { EmptyState, ErrorState, SkeletonRows } from '../../components/ui/StateViews'
import { Timestamp } from '../../components/ui/Timestamp'
import { useApiQuery } from '../../hooks/useApiQuery'
import { listAuditEvents } from '../../services/api/auth'
import { AUDIT_ACTIONS, type AuditEvent, type AuditParty } from '../../types/auth'
import { formatNumber } from '../../utils/format'
import { plural } from '../../utils/plural'

const PAGE_SIZE = 50
const UUID_PATTERN = /^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/i

function parseAction(value: string | null): string | undefined {
  return value && (AUDIT_ACTIONS as readonly string[]).includes(value) ? value : undefined
}

function parsePage(value: string | null): number {
  const page = Number.parseInt(value ?? '', 10)
  return Number.isFinite(page) && page > 0 ? page : 1
}

/** Detail values are data written by the server; they are shown as text, never markup. */
function formatDetail(value: unknown): string {
  return typeof value === 'string' ? value : JSON.stringify(value)
}

function Party({ party, fallback }: { party: AuditParty | null; fallback: string }) {
  if (!party) return <span className="subtle">{fallback}</span>
  return party.email ? <bdi>{party.email}</bdi> : <span className="mono subtle">{party.id}</span>
}

export function AdminAuditPage() {
  const actionId = useId()
  const [searchParams, setSearchParams] = useSearchParams()
  const action = parseAction(searchParams.get('action'))
  const rawUser = searchParams.get('user')
  const user = rawUser && UUID_PATTERN.test(rawUser) ? rawUser : undefined
  const page = parsePage(searchParams.get('page'))
  const offset = (page - 1) * PAGE_SIZE

  const events = useApiQuery(JSON.stringify({ action, user, offset }), (signal) =>
    listAuditEvents({ action, user, limit: PAGE_SIZE, offset }, signal),
  )
  const data = events.data
  const total = data?.total ?? 0
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE))

  function update(changes: Record<string, string | null>) {
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current)
        for (const [key, value] of Object.entries(changes)) {
          if (value) next.set(key, value)
          else next.delete(key)
        }
        if (!('page' in changes)) next.delete('page')
        return next
      },
      { replace: true },
    )
  }

  return (
    <>
      <PageHeader
        eyebrow="Administration"
        title="Audit Log"
        description="Sign-ins, account changes and administrative actions, newest first. Entries can't be edited or deleted from the application."
        actions={
          <Button icon="refresh" onClick={events.reload} loading={events.isLoading && Boolean(data)}>
            Refresh
          </Button>
        }
      />
      <div className="stack">
        <Card>
          <div className="row" style={{ alignItems: 'flex-end', gap: 'var(--space-4)' }}>
            <div className="field">
              <label className="field__label" htmlFor={actionId}>
                Event
              </label>
              <select
                id={actionId}
                className="select input--mono"
                value={action ?? ''}
                onChange={(event) => update({ action: event.target.value || null })}
              >
                <option value="">All events</option>
                {AUDIT_ACTIONS.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
            {user && (
              <div className="row">
                <span className="chip">
                  Account <span className="mono">{user}</span>
                </span>
                <Button variant="ghost" size="sm" icon="x" onClick={() => update({ user: null })}>
                  Show all accounts
                </Button>
              </div>
            )}
          </div>
        </Card>

        <Card flush title="Events" subtitle={data ? `${formatNumber(total)} ${plural(total, 'event')}` : undefined}>
          {events.error ? (
            <ErrorState error={events.error} onRetry={events.reload} />
          ) : !data ? (
            <SkeletonRows rows={8} label="Loading audit events" />
          ) : data.results.length === 0 ? (
            <EmptyState icon="file-text" title="No events recorded for this filter" />
          ) : (
            <>
              <AuditTable events={data.results} />
              <nav className="pagination" aria-label="Audit log pages">
                <span className="tabular">
                  {formatNumber(offset + 1)}–{formatNumber(offset + data.count)} of {formatNumber(total)}
                </span>
                <div className="row">
                  <Button size="sm" disabled={page <= 1} onClick={() => update({ page: String(page - 1) })}>
                    Previous
                  </Button>
                  <span className="tabular">
                    Page {page} of {pageCount}
                  </span>
                  <Button size="sm" disabled={page >= pageCount} onClick={() => update({ page: String(page + 1) })}>
                    Next
                  </Button>
                </div>
              </nav>
            </>
          )}
        </Card>
        <Notice>
          The log records who did what and when, never passwords, tokens or analyzed content. Failed sign-ins for
          addresses without an account appear only in the server log, and without the address.
        </Notice>
      </div>
    </>
  )
}

function AuditTable({ events }: { events: AuditEvent[] }) {
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="visually-hidden">Audit events</caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Event</th>
            <th scope="col">Actor</th>
            <th scope="col">Target</th>
            <th scope="col" className="col--wide-only">
              Source
            </th>
            <th scope="col">Details</th>
          </tr>
        </thead>
        <tbody>
          {events.map((event) => (
            <tr key={event.id}>
              <td className="muted" style={{ whiteSpace: 'nowrap' }}>
                <Timestamp iso={event.occurred_at} />
              </td>
              <td>
                <code className="audit-action">{event.action}</code>
              </td>
              <td>
                <Party party={event.actor} fallback={event.details.via === 'cli' ? 'Operator CLI' : '—'} />
              </td>
              <td>
                <Party party={event.target} fallback="—" />
              </td>
              <td className="col--wide-only mono subtle" title={event.request_id ? `Request ${event.request_id}` : undefined}>
                {event.ip_address ?? '—'}
              </td>
              <td>
                <ul className="audit-details">
                  {Object.entries(event.details).map(([key, value]) => (
                    <li key={key}>
                      <span className="subtle">{key}</span> {formatDetail(value)}
                    </li>
                  ))}
                </ul>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
