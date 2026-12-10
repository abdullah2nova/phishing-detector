import { Link } from 'react-router-dom'
import { Icon } from '../ui/Icon'

export function Brand() {
  return (
    <Link to="/" className="brand" aria-label="Phishing Guard home">
      <span className="brand__mark" aria-hidden="true">
        <Icon name="shield-check" size={19} />
      </span>
      <span>
        <span className="brand__name">Phishing Guard</span>
        <span className="brand__tag">Threat analysis console</span>
      </span>
    </Link>
  )
}
