import { useEffect, useId, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { accountsEnabled, useAuth } from '../app/auth'
import { usePreferences } from '../app/preferences'
import { HistoryDetail } from '../components/history/HistoryDetail'
import { HistoryTable } from '../components/history/HistoryTable'
import { Button } from '../components/ui/Button'
import { Card } from '../components/ui/Card'
import { Icon } from '../components/ui/Icon'
import { Notice } from '../components/ui/Notice'
import { PageHeader } from '../components/ui/PageHeader'
import { EmptyState, ErrorState, HistoryDisabledState, SkeletonRows } from '../components/ui/StateViews'
import { ToggleGroup } from '../components/ui/ToggleGroup'
import { useApiQuery } from '../hooks/useApiQuery'
import { countLabel, useI18n } from '../i18n/i18n'
import { useDebouncedValue } from '../hooks/useDebouncedValue'
import { getHistory } from '../services/api/endpoints'
import { RISK_LEVELS, type RecordType, type RiskLevel } from '../types/api'
import type { HistoryScope } from '../types/auth'
import { formatNumber } from '../utils/format'
import { RISK_META } from '../utils/risk'
import { msg } from '../i18n/i18n'

type TypeFilter = 'all' | RecordType

const TYPE_OPTIONS = [
  { value: 'all', label: msg('All') },
  { value: 'message', label: msg('Messages') },
  { value: 'url', label: msg('URL scans') },
] as const

const SCOPE_OPTIONS = [
  { value: 'mine', label: msg('Mine') },
  { value: 'all', label: msg('All users') },
  { value: 'legacy', label: msg('Unowned') },
] as const

const MAX_SEARCH_LENGTH = 200

function parseType(value: string | null): TypeFilter {
  return value === 'message' || value === 'url' ? value : 'all'
}

function parseLevels(value: string | null): RiskLevel[] {
  const requested = (value ?? '').split(',').map((part) => part.trim().toUpperCase())
  return RISK_LEVELS.filter((level) => requested.includes(level))
}

function parseScope(value: string | null): HistoryScope {
  return value === 'all' || value === 'legacy' ? value : 'mine'
}

function parsePage(value: string | null): number {
  const page = Number.parseInt(value ?? '', 10)
  return Number.isFinite(page) && page > 0 ? page : 1
}

export function HistoryPage() {
  const { preferences } = usePreferences()
  const { t } = useI18n()
  const auth = useAuth()
  const [searchParams, setSearchParams] = useSearchParams()
  const searchId = useId()

  const type = parseType(searchParams.get('type'))
  const levels = parseLevels(searchParams.get('level'))
  const page = parsePage(searchParams.get('page'))
  const selectedId = searchParams.get('id')
  const urlQuery = (searchParams.get('q') ?? '').slice(0, MAX_SEARCH_LENGTH)
  // Wider views are for administrators; everyone else always gets their own records.
  const canReadAll = auth.can('history:read_all')
  const scope = canReadAll ? parseScope(searchParams.get('scope')) : 'mine'

  // The search box is local state for responsive typing; it is committed to the URL after a pause.
  const [searchInput, setSearchInput] = useState(urlQuery)
  const debouncedSearch = useDebouncedValue(searchInput.trim(), 300)

  function updateParams(changes: Record<string, string | null>, resetPage = true) {
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current)
        for (const [key, value] of Object.entries(changes)) {
          if (value === null || value === '') next.delete(key)
          else next.set(key, value)
        }
        if (resetPage) next.delete('page')
        return next
      },
      { replace: true },
    )
  }

  useEffect(() => {
    // Commit only once typing has settled, so a stale debounced value can never
    // overwrite a newer change (e.g. "Clear filters").
    if (debouncedSearch !== searchInput.trim() || debouncedSearch === urlQuery) return
    setSearchParams(
      (current) => {
        const next = new URLSearchParams(current)
        if (debouncedSearch) next.set('q', debouncedSearch)
        else next.delete('q')
        next.delete('page')
        return next
      },
      { replace: true },
    )
  }, [debouncedSearch, searchInput, urlQuery, setSearchParams])

  const pageSize = preferences.historyPageSize
  const offset = (page - 1) * pageSize
  const queryKey = JSON.stringify({ type, levels, q: urlQuery, offset, pageSize, scope })
  const history = useApiQuery(queryKey, (signal) =>
    getHistory({ type: type === 'all' ? undefined : type, levels, q: urlQuery, limit: pageSize, offset, scope }, signal),
  )

  const data = history.data
  const total = data?.total ?? 0
  const pageCount = Math.max(1, Math.ceil(total / pageSize))
  const selected = data?.results.find((record) => record.id === selectedId) ?? null
  const filtersActive = type !== 'all' || levels.length > 0 || urlQuery !== ''

  function toggleLevel(level: RiskLevel) {
    const next = levels.includes(level) ? levels.filter((item) => item !== level) : [...levels, level]
    updateParams({ level: next.join(',') })
  }

  function clearFilters() {
    setSearchInput('')
    // The scope is a view, not a filter, so it survives "Clear filters".
    const kept = new URLSearchParams(selectedId ? { id: selectedId } : {})
    if (scope !== 'mine') kept.set('scope', scope)
    setSearchParams(kept, { replace: true })
  }

  if (history.error?.isFeatureDisabled) {
    return (
      <>
        <PageHeader eyebrow={t('Investigate')} title={t('Analysis History')} />
        <Card>
          <HistoryDisabledState />
        </Card>
      </>
    )
  }

  return (
    <>
      <PageHeader
        eyebrow={t('Investigate')}
        title={t('Analysis History')}
        description={t('Every message analysis and URL scan recorded by the backend, newest first.')}
        actions={
          <Button icon="refresh" onClick={history.reload} loading={history.isLoading && Boolean(data)}>
            {t('Refresh')}
          </Button>
        }
      />

      <div className="stack">
        <Card>
          <div className="row" style={{ alignItems: 'flex-end', gap: 'var(--space-4)' }}>
            <div className="field" style={{ flex: '1 1 260px' }}>
              <label className="field__label" htmlFor={searchId}>
                {t('Search')}
              </label>
              <div className="input-with-icon">
                <Icon name="search" />
                <input
                  id={searchId}
                  className="input"
                  type="search"
                  value={searchInput}
                  maxLength={MAX_SEARCH_LENGTH}
                  onChange={(event) => setSearchInput(event.target.value)}
                  dir="auto"
                  placeholder={t('Text in a message, URL, or hostname')}
                />
              </div>
            </div>
            <div className="field">
              <span className="field__label" id={`${searchId}-type`}>
                {t('Type')}
              </span>
              <ToggleGroup
                label={t('Analysis type')}
                options={TYPE_OPTIONS.map((option) => ({ ...option, label: t(option.label) }))}
                value={type}
                onChange={(value) => updateParams({ type: value === 'all' ? null : value })}
              />
            </div>
            <div className="field">
              <span className="field__label">{t('Risk level')}</span>
              <div className="toggle-group" role="group" aria-label={t('Risk level filter')}>
                {RISK_LEVELS.map((level) => (
                  <button
                    key={level}
                    type="button"
                    className="toggle-group__item"
                    aria-pressed={levels.includes(level)}
                    onClick={() => toggleLevel(level)}
                  >
                    <span className="legend__item">
                      <span className={`legend__swatch swatch--${RISK_META[level].tone}`} aria-hidden="true" />
                      {t(RISK_META[level].short)}
                    </span>
                  </button>
                ))}
              </div>
            </div>
            {canReadAll && (
              <div className="field">
                <span className="field__label">{t('Records from')}</span>
                <ToggleGroup
                  label={t('Whose records')}
                  options={SCOPE_OPTIONS.map((option) => ({ ...option, label: t(option.label) }))}
                  value={scope}
                  onChange={(value) => updateParams({ scope: value === 'mine' ? null : value, id: null })}
                />
              </div>
            )}
            {filtersActive && (
              <Button variant="ghost" icon="x" onClick={clearFilters}>
                {t('Clear filters')}
              </Button>
            )}
          </div>
        </Card>

        <div className="grid grid--main-side">
          <Card
            flush
            title={t('Records')}
            subtitle={
              data
                ? countLabel(t, total, '{count} matching record', '{count} matching records', formatNumber(total))
                : history.isLoading
                  ? t('Loading…')
                  : undefined
            }
          >
            {history.error ? (
              <ErrorState error={history.error} onRetry={history.reload} />
            ) : !data ? (
              <SkeletonRows rows={6} label={t('Loading history')} />
            ) : data.results.length === 0 ? (
              filtersActive ? (
                <EmptyState
                  icon="search"
                  title={t('No records match these filters')}
                  action={<Button onClick={clearFilters}>{t('Clear filters')}</Button>}
                />
              ) : (
                <EmptyState title={t('No analyses recorded yet')}>
                  {t('Run a message analysis or URL scan and it will appear here.')}
                </EmptyState>
              )
            ) : (
              <>
                <div aria-busy={history.isLoading} style={{ opacity: history.isLoading ? 0.6 : 1 }}>
                  <HistoryTable
                    caption={t('Analysis history')}
                    records={data.results}
                    selectedId={selectedId}
                    onSelect={(record) => updateParams({ id: record.id }, false)}
                  />
                </div>
                <nav className="pagination" aria-label={t('History pages')}>
                  <span className="tabular">
                    {t('{first}–{last} of {total}', {
                      first: formatNumber(offset + 1),
                      last: formatNumber(offset + data.count),
                      total: formatNumber(total),
                    })}
                  </span>
                  <div className="row">
                    <Button
                      size="sm"
                      disabled={page <= 1}
                      onClick={() => updateParams({ page: String(page - 1) }, false)}
                    >
                      {t('Previous')}
                    </Button>
                    <span className="tabular">
                      {t('Page {page} of {count}', { page: formatNumber(page), count: formatNumber(pageCount) })}
                    </span>
                    <Button
                      size="sm"
                      disabled={page >= pageCount}
                      onClick={() => updateParams({ page: String(page + 1) }, false)}
                    >
                      {t('Next')}
                    </Button>
                  </div>
                </nav>
              </>
            )}
          </Card>

          <div className="detail-panel">
            <Card
              title={t('Details')}
              actions={
                selected ? (
                  <Button variant="ghost" size="sm" icon="x" onClick={() => updateParams({ id: null }, false)}>
                    {t('Close')}
                  </Button>
                ) : undefined
              }
            >
              {selected ? (
                <>
                  {scope === 'mine' && auth.config?.soc_enabled && auth.can('incident:create') && (
                    <Link className="btn btn--secondary" to={`/incidents?analysis=${encodeURIComponent(selected.id)}`}>{t('Escalate to SOC')}</Link>
                  )}
                  <HistoryDetail record={selected} />
                </>
              ) : selectedId && data ? (
                <EmptyState compact icon="search" title={t('Record not on this page')}>
                  {t("It may be filtered out, on another page, or no longer in the server's in-memory history.")}
                </EmptyState>
              ) : (
                <EmptyState compact icon="eye" title={t('Select a record')}>
                  {t('Choose a row to see the full analysis.')}
                </EmptyState>
              )}
            </Card>
          </div>
        </div>

        {accountsEnabled(auth.status) ? (
          <Notice>
            {t(
              scope === 'mine'
                ? 'Only your own analyses are listed. Other users cannot see them.'
                : scope === 'all'
                  ? "You are viewing every user's analyses. This access is recorded in the audit log."
                  : 'You are viewing records created before accounts existed. They belong to no user, and this access is recorded in the audit log.',
            )}{' '}
            {t('History contains the full text of analyzed messages.')}
          </Notice>
        ) : (
          <Notice>
            {t(
              "History is held in the backend's memory, capped at a fixed number of records, and cleared when the server restarts. It contains the full text of analyzed messages.",
            )}
          </Notice>
        )}
      </div>
    </>
  )
}
