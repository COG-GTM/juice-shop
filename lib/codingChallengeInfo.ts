/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { safeLoad } from 'js-yaml'
import logger from './logger'

const codefixesDir = 'data/static/codefixes'

export interface CodingChallengeInfo {
  fixes: Array<{ id: number, explanation: string }>
  hints?: string[]
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype

const isFix = (value: unknown): value is { id: number, explanation: string } =>
  isRecord(value) && typeof value.id === 'number' && typeof value.explanation === 'string'

export const parseCodingChallengeInfo = (content: string): CodingChallengeInfo | null => {
  const data: unknown = safeLoad(content)
  if (!isRecord(data)) return null
  const fixes = Array.isArray(data.fixes) && data.fixes.every(isFix) ? data.fixes : []
  const hints = Array.isArray(data.hints) && data.hints.every(hint => typeof hint === 'string') ? data.hints as string[] : undefined
  return {
    fixes: fixes.map(({ id, explanation }) => ({ id, explanation })),
    hints
  }
}

export const loadCodingChallengeInfo = (key: string): CodingChallengeInfo | null => {
  if (!/^[a-zA-Z0-9]+$/.test(key)) return null
  const infoPath = `${codefixesDir}/${key}.info.yml`
  if (!fs.existsSync(infoPath)) return null
  try {
    return parseCodingChallengeInfo(fs.readFileSync(infoPath, 'utf8'))
  } catch (err) {
    logger.warn(`Coding challenge info file ${infoPath} is not valid YAML and was ignored (${err instanceof Error ? err.name : 'Error'})`)
    return null
  }
}
