/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import i18n from 'i18n'
import { type Request, type Response, type NextFunction } from 'express'

type Translate = (phrase: unknown, ...args: unknown[]) => unknown

interface Translatable {
  __: Translate
  locale?: unknown
  getCatalog: (locale?: string) => Record<string, unknown> | undefined
}

const htmlEscapes: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '/': '&#x2F;', '`': '&#x60;', '=': '&#x3D;' }
const escapeHtml = (value: string) => value.replace(/[&<>"'`=/]/g, (char) => htmlEscapes[char])

const interpolate = (phrase: string, replacements: unknown) => {
  if (typeof replacements !== 'object' || replacements === null) return phrase
  return phrase.replace(/{{\s*(\w+)\s*}}/g, (match, key: string) =>
    Object.prototype.hasOwnProperty.call(replacements, key) ? escapeHtml(String((replacements as Record<string, unknown>)[key])) : match)
}

const isKnown = (target: Translatable, phrase: string, locale: unknown = target.locale) => {
  if (typeof locale !== 'string' || !i18n.getLocales().includes(locale)) return false
  const catalog = target.getCatalog(locale)
  return typeof catalog === 'object' && catalog !== null && Object.prototype.hasOwnProperty.call(catalog, phrase)
}

// i18n adds every unknown phrase to its in-memory catalog, so user-editable texts must not reach it unchecked
const guard = (target: Translatable) => {
  const translate = target.__
  target.__ = (phrase: unknown, ...args: unknown[]) => {
    if (typeof phrase === 'string') {
      return isKnown(target, phrase) ? translate(phrase, ...args) : interpolate(phrase, args[0])
    }
    if (typeof phrase === 'object' && phrase !== null) {
      const { phrase: text, locale } = phrase as { phrase?: unknown, locale?: unknown }
      if (typeof text === 'string' && !isKnown(target, text, locale)) {
        return interpolate(text, args[0])
      }
      return translate(phrase, ...args)
    }
    return phrase
  }
}

export const knownPhrasesOnly = () => (req: Request, res: Response, next: NextFunction) => {
  guard(req as unknown as Translatable)
  guard(res as unknown as Translatable)
  if (typeof res.locals.__ === 'function') res.locals.__ = res.__
  next()
}
