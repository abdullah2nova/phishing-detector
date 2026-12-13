import { useId, useState, type KeyboardEvent } from 'react'
import { displayNameOf } from '../../app/auth'
import { AccountStateBadges, RoleBadge } from '../../components/auth/badges'
import { UserDetailPanel } from '../../components/admin/UserDetailPanel'
import { Button } from '../../components/ui/Button'
import { Card } from '../../components/ui/Card'
import { Icon } from '../../components/ui/Icon'
import { PageHeader } from '../../components/ui/PageHeader'
import { EmptyState, ErrorState, SkeletonRows } from '../../components/ui/StateViews'
import { Timestamp } from '../../components/ui/Timestamp'
import { ToggleGroup } from '../../components/ui/ToggleGroup'
import { useApiQuery } from '../../hooks/useApiQuery'
import { useDebouncedValue } from '../../hooks/useDebouncedValue'
import { listUsers } from '../../services/api/auth'
import type { AdminUser, Role, UserStatus } from '../../types/auth'
import { formatNumber } from '../../utils/format'
import { plural } from '../../utils/plural'

const PAGE_SIZE = 25
const MAX_SEARCH_LENGTH = 200

type RoleFilter = 'all' | Role
type StatusFilter = 'all' | UserStatus

const ROLE_FILTERS = [
  { value: 'all', label: 'All roles' },
  { value: 'user', label: 'Users' },
  { value: 'analyst', label: 'Analysts' },
  { value: 'admin', label: 'Admins' },
] as const

const STATUS_FILTERS = [
  { value: 'all', label: 'Any status' },
  { value: 'active', label: 'Active' },
  { value: 'suspended', label: 'Suspended' },
] as const

export function AdminUsersPage() {
  const searchId = useId()
  const [search, setSearch] = useState('')
  const query = useDebouncedValue(search.trim(), 300)
  const [role, setRole] = useState<RoleFilter>('all')
  const [status, setStatus] = useState<StatusFilter>('all')
  const [selectedId, setSelectedId] = useState<string | null>(null)

  // The page number belongs to one set of filters: change a filter, start at page 1.
  const filterKey = JSON.stringify({ query, role, status })
  const [paging, setPaging] = useState({ key: filterKey, page: 1 })
  const page = paging.key === filterKey ? paging.page : 1
  const offset = (page - 1) * PAGE_SIZE

  const users = useApiQuery(`${filterKey}:${offset}`, (signal) =>
    listUsers(
      {
        q: query,
        role: role === 'all' ? undefined : role,
        status: status === 'all' ? undefined : status,
        limit: PAGE_SIZE,
        offset,
      },
      signal,
    ),
  )
  const data = users.data
  const total = data?.total ?? 0
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE))

  return (
    <>
      <PageHeader
        eyebrow="Administration"
        title="User Management"
        description="Accounts, roles and access. Every change made here is written to the audit log."
        actions={
          <Button icon="refresh" onClick={users.reload} loading={users.isLoading && Boolean(data)}>
            Refresh
          </Button>
        }
      />
      <div className="stack">
        <Card>
          <div className="row" style={{ alignItems: 'flex-end', gap: 'var(--space-4)' }}>
            <div className="field" style={{ flex: '1 1 260px' }}>
              <label className="field__label" htmlFor={searchId}>
                Search
              </label>
              <div className="input-with-icon">
                <Icon name="search" />
                <input
                  id={searchId}
                  className="input"
                  type="search"
                  value={search}
                  maxLength={MAX_SEARCH_LENGTH}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Email or display name"
                  dir="auto"
                />
              </div>
            </div>
            <div className="field">
              <span className="field__label">Role</span>
              <ToggleGroup label="Role filter" options={ROLE_FILTERS} value={role} onChange={setRole} />
            </div>
            <div className="field">
              <span className="field__label">Status</span>
              <ToggleGroup label="Status filter" options={STATUS_FILTERS} value={status} onChange={setStatus} />
            </div>
          </div>
        </Card>

        <div className="grid grid--main-side">
          <Card
            flush
            title="Accounts"
            subtitle={data ? `${formatNumber(total)} matching ${plural(total, 'account')}` : users.isLoading ? 'Loading…' : undefined}
          >
            {users.error ? (
              <ErrorState error={users.error} onRetry={users.reload} />
            ) : !data ? (
              <SkeletonRows rows={6} label="Loading accounts" />
            ) : data.results.length === 0 ? (
              <EmptyState icon="users" title="No accounts match these filters" />
            ) : (
              <>
                <UserTable users={data.results} selectedId={selectedId} onSelect={(user) => setSelectedId(user.id)} />
                <nav className="pagination" aria-label="Account pages">
                  <span className="tabular">
                    {formatNumber(offset + 1)}–{formatNumber(offset + data.count)} of {formatNumber(total)}
                  </span>
                  <div className="row">
                    <Button size="sm" disabled={page <= 1} onClick={() => setPaging({ key: filterKey, page: page - 1 })}>
                      Previous
                    </Button>
                    <span className="tabular">
                      Page {page} of {pageCount}
                    </span>
                    <Button
                      size="sm"
                      disabled={page >= pageCount}
                      onClick={() => setPaging({ key: filterKey, page: page + 1 })}
                    >
                      Next
                    </Button>
                  </div>
                </nav>
              </>
            )}
          </Card>

          <div className="detail-panel">
            {selectedId ? (
              <UserDetailPanel
                key={selectedId}
                userId={selectedId}
                onClose={() => setSelectedId(null)}
                onChanged={users.reload}
              />
            ) : (
              <Card title="Details">
                <EmptyState compact icon="user" title="Select an account">
                  Choose a row to see the account and manage its access.
                </EmptyState>
              </Card>
            )}
          </div>
        </div>
      </div>
    </>
  )
}

function UserTable({
  users,
  selectedId,
  onSelect,
}: {
  users: AdminUser[]
  selectedId: string | null
  onSelect: (user: AdminUser) => void
}) {
  function handleKeyDown(event: KeyboardEvent<HTMLTableRowElement>, user: AdminUser) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      onSelect(user)
    }
  }

  return (
    <div className="table-wrap">
      <table className="table table--interactive">
        <caption className="visually-hidden">User accounts</caption>
        <thead>
          <tr>
            <th scope="col">Account</th>
            <th scope="col">Role</th>
            <th scope="col">Status</th>
            <th scope="col" className="num">
              Sessions
            </th>
            <th scope="col" className="col--wide-only">
              Last sign-in
            </th>
          </tr>
        </thead>
        <tbody>
          {users.map((user) => (
            <tr
              key={user.id}
              tabIndex={0}
              aria-current={user.id === selectedId ? 'true' : undefined}
              data-selected={user.id === selectedId ? 'true' : undefined}
              onClick={() => onSelect(user)}
              onKeyDown={(event) => handleKeyDown(event, user)}
            >
              <td className="table__subject-cell">
                <div className="table__subject">
                  <bdi>{displayNameOf(user)}</bdi>
                </div>
                {user.display_name && (
                  <div className="subtle table__subject">
                    <bdi>{user.email}</bdi>
                  </div>
                )}
              </td>
              <td>
                <RoleBadge role={user.role} />
              </td>
              <td>
                <AccountStateBadges user={user} />
              </td>
              <td className="num">{formatNumber(user.active_sessions)}</td>
              <td className="col--wide-only muted" style={{ whiteSpace: 'nowrap' }}>
                {user.last_login_at ? <Timestamp iso={user.last_login_at} relative /> : 'Never'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
