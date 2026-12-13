import { msg } from '../../i18n/i18n'
import type { DemoSample } from '../../types/api'

/**
 * The guided demo: which synthetic samples it walks through, in order, and
 * what each step is meant to show. The text comes from GET /api/samples and
 * every result from the real analysis endpoints; nothing here states what a
 * result will be. tests/test_demo_dataset.py checks each sample id exists in
 * app/demo/dataset.json with this kind and is served to the demo.
 */
export interface DemoStep {
  sampleId: string
  kind: DemoSample['kind']
  title: string
  purpose: string
  lookFor: string
}

export const DEMO_STEPS: readonly DemoStep[] = [
  {
    sampleId: 'msg-ar-gulf-otp-theft',
    kind: 'message',
    title: msg('A suspicious Arabic message'),
    purpose: msg('A Gulf-dialect message that asks for a one-time verification code, the most common way accounts are taken over.'),
    lookFor: msg('Which tactics were detected, and which words in the message matched each one.'),
  },
  {
    sampleId: 'msg-ar-msa-government-fine',
    kind: 'message',
    title: msg('An impersonation attempt'),
    purpose: msg('A Modern Standard Arabic message that claims to come from a government service and demands payment of a fine.'),
    lookFor: msg('The impersonation indicator, and the note that naming an organization is not proof the message came from it.'),
  },
  {
    sampleId: 'msg-ar-legit-appointment',
    kind: 'message',
    title: msg('A legitimate message'),
    purpose: msg('An ordinary appointment reminder with no request for codes, payment or links.'),
    lookFor: msg('How the result is worded when little or nothing is found: an absence of indicators is never presented as proof of safety.'),
  },
  {
    sampleId: 'url-gov-lookalike',
    kind: 'url',
    title: msg('A suspicious URL'),
    purpose: msg('A link built to look like a government portal on a domain that is not the official one. It is analyzed offline and never opened.'),
    lookFor: msg('Which indicators were scored, the evidence behind each one, and the hostname in the URL structure.'),
  },
  {
    sampleId: 'msg-ar-legit-otp-notice',
    kind: 'message',
    title: msg('A limit worth knowing'),
    purpose: msg('A legitimate notice that a code was sent. It shares vocabulary with code-theft messages, which rule-based indicators cannot always tell apart.'),
    lookFor: msg('Compare the result with the label. Indicators are reasons for caution, not a verdict, and can appear in legitimate text.'),
  },
]
