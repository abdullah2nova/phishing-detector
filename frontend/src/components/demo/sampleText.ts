import { msg } from '../../i18n/i18n'
import type { DemoSample } from '../../types/api'

/** What a sample was written to represent. Never a detection result. */
export const SAMPLE_LABEL_TEXT: Record<DemoSample['label'], string> = {
  phishing: msg('Written as phishing'),
  suspicious: msg('Written as suspicious'),
  legitimate: msg('Written as legitimate'),
}

export const SAMPLE_LANGUAGE_TEXT: Record<DemoSample['language'], string> = {
  'ar-msa': msg('Modern Standard Arabic'),
  'ar-gulf': msg('Gulf dialect'),
  arabizi: msg('Arabizi'),
  mixed: msg('Mixed Arabic and English'),
  en: msg('English'),
  none: msg('URL'),
}

export function sampleTitle(sample: DemoSample, lang: 'en' | 'ar'): string {
  return sample.title[lang] || sample.title.en
}
