/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

type Translate = (phrase: unknown, ...args: unknown[]) => string

interface Translatable {
  __: Translate
  getCatalog: () => Record<string, unknown> | undefined
}

const interpolate = (phrase: string, replacements: unknown) => {
  if (typeof replacements !== 'object' || replacements === null) return phrase
  return phrase.replace(/{{\s*(\w+)\s*}}/g, (match, key: string) =>
    Object.prototype.hasOwnProperty.call(replacements, key) ? String((replacements as Record<string, unknown>)[key]) : match)
}

// i18n adds every unknown phrase to its in-memory catalog, so user-editable texts must not reach it unchecked
const guard = (target: Translatable) => {
  const translate = target.__
  target.__ = (phrase: unknown, ...args: unknown[]) => {
    if (typeof phrase === 'string') {
      const catalog = target.getCatalog()
      if (typeof catalog !== 'object' || catalog === null || !Object.prototype.hasOwnProperty.call(catalog, phrase)) {
        return interpolate(phrase, args[0])
      }
    }
    return translate(phrase, ...args)
  }
}

export const knownPhrasesOnly = () => (req: Request, res: Response, next: NextFunction) => {
  guard(req as unknown as Translatable)
  guard(res as unknown as Translatable)
  if (typeof res.locals.__ === 'function') res.locals.__ = res.__
  next()
}
