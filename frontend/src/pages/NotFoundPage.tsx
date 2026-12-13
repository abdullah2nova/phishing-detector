import { Link } from 'react-router-dom'
import { Card } from '../components/ui/Card'
import { EmptyState } from '../components/ui/StateViews'
import { useI18n } from '../i18n/i18n'

export function NotFoundPage() {
  const { t } = useI18n()
  return (
    <Card>
      <EmptyState
        icon="search"
        title={t('Page not found')}
        action={
          <Link className="btn btn--primary btn--sm" to="/">
            {t('Back to dashboard')}
          </Link>
        }
      >
        {t('The page you requested does not exist.')}
      </EmptyState>
    </Card>
  )
}
