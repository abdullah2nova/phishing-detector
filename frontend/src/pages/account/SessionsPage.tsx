import { useAuth } from '../../app/auth'
import { FormError } from '../../components/auth/AuthPanel'
import { Button } from '../../components/ui/Button'
import { Card } from '../../components/ui/Card'
import { Notice } from '../../components/ui/Notice'
import { PageHeader } from '../../components/ui/PageHeader'
import { ErrorState, SkeletonRows } from '../../components/ui/StateViews'
import { Timestamp } from '../../components/ui/Timestamp'
import { useApiMutation } from '../../hooks/useApiMutation'
import { useApiQuery } from '../../hooks/useApiQuery'
import { countLabel, useI18n } from '../../i18n/i18n'
import { listOwnSessions, revokeOtherSessions, revokeOwnSession } from '../../services/api/auth'
import type { ActiveSession } from '../../types/auth'
import { describeUserAgent } from '../../utils/access'
import { formatNumber } from '../../utils/format'

export function SessionsPage() {
  const auth = useAuth()
  const { t } = useI18n()
  const sessions = useApiQuery('own-sessions', (signal) => listOwnSessions(signal))
  const revokeOne = useApiMutation(async (session: ActiveSession, signal) => {
    const result = await revokeOwnSession(session.id, signal)
    if (result.signed_out) auth.sessionEnded()
    else sessions.reload()
    return result
  })
  const revokeOthers = useApiMutation(async (_: void, signal) => {
    const result = await revokeOtherSessions(signal)
    sessions.reload()
    return result
  })
  const list = sessions.data?.sessions ?? []
  const others = list.filter((session) => !session.current).length

  return (
    <>
      <PageHeader
        eyebrow={t('Account')}
        title={t('Sessions')}
        description={t("Every place your account is signed in right now. Sign out anything you don't recognize.")}
        actions={
          <Button
            icon="log-out"
            disabled={others === 0}
            loading={revokeOthers.status === 'pending'}
            onClick={() => void revokeOthers.run()}
          >
            {t('Sign out other sessions')}
          </Button>
        }
      />
      <div className="stack">
        <FormError error={revokeOne.error ?? revokeOthers.error} />
        {revokeOthers.status === 'success' && revokeOthers.data && (
          <Notice tone="info" icon="check-circle" role="status">
            {countLabel(
              t,
              revokeOthers.data.revoked,
              'Signed out {count} other session.',
              'Signed out {count} other sessions.',
              formatNumber(revokeOthers.data.revoked),
            )}
          </Notice>
        )}
        <Card
          flush
          title={t('Active sessions')}
          subtitle={
            sessions.data
              ? countLabel(t, list.length, '{count} session', '{count} sessions', formatNumber(list.length))
              : undefined
          }
        >
          {sessions.error ? (
            <ErrorState error={sessions.error} onRetry={sessions.reload} />
          ) : !sessions.data ? (
            <SkeletonRows rows={3} label={t('Loading sessions')} />
          ) : (
            <div className="table-wrap">
              <table className="table">
                <caption className="visually-hidden">{t('Active sessions')}</caption>
                <thead>
                  <tr>
                    <th scope="col">{t('Device')}</th>
                    <th scope="col">{t('IP address')}</th>
                    <th scope="col">{t('Signed in')}</th>
                    <th scope="col">{t('Last active')}</th>
                    <th scope="col">{t('Expires')}</th>
                    <th scope="col">
                      <span className="visually-hidden">{t('Actions')}</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((session) => (
                    <tr key={session.id}>
                      <td>
                        <span title={session.user_agent ?? undefined}>{describeUserAgent(session.user_agent, t)}</span>
                        {session.current && (
                          <span className="badge badge--accent" style={{ marginInlineStart: 8 }}>
                            {t('This session')}
                          </span>
                        )}
                      </td>
                      <td className="mono" dir="ltr">
                        {session.ip_address ?? '—'}
                      </td>
                      <td>
                        <Timestamp iso={session.created_at} />
                      </td>
                      <td>
                        <Timestamp iso={session.last_seen_at} relative />
                      </td>
                      <td>
                        <Timestamp iso={session.expires_at} />
                      </td>
                      <td className="num">
                        <Button
                          size="sm"
                          variant="ghost"
                          disabled={revokeOne.status === 'pending'}
                          onClick={() => void revokeOne.run(session)}
                          aria-label={
                            session.current
                              ? t('Sign out this session')
                              : t('Sign out {device}', { device: describeUserAgent(session.user_agent, t) })
                          }
                        >
                          {t('Sign out')}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <Notice>
          {t(
            "Device names come from each browser's User-Agent header and are easy to fake, so treat them as a hint. When in doubt, sign the session out and change your password.",
          )}
        </Notice>
      </div>
    </>
  )
}
