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
  hints: string[]
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

export const parseCodingChallengeInfo = (content: string): CodingChallengeInfo | null => {
  const data: unknown = safeLoad(content)
  if (!isRecord(data)) return null
  if (data.fixes !== undefined && !Array.isArray(data.fixes)) return null
  if (data.hints !== undefined && !Array.isArray(data.hints)) return null
  const fixes = (data.fixes ?? []) as unknown[]
  const hints = (data.hints ?? []) as unknown[]
  if (!fixes.every(fix => isRecord(fix) && typeof fix.id === 'number' && typeof fix.explanation === 'string')) return null
  if (!hints.every(hint => typeof hint === 'string')) return null
  return {
    fixes: fixes.map(fix => ({ id: (fix as { id: number }).id, explanation: (fix as { explanation: string }).explanation })),
    hints: hints as string[]
  }
}

export const loadCodingChallengeInfo = (key: string): CodingChallengeInfo | null => {
  if (!/^[a-zA-Z0-9]+$/.test(key)) return null
  const infoPath = `${codefixesDir}/${key}.info.yml`
  if (!fs.existsSync(infoPath)) return null
  try {
    return parseCodingChallengeInfo(fs.readFileSync(infoPath, 'utf8'))
  } catch (err) {
    logger.warn(`Coding challenge info file ${infoPath} could not be parsed: ${err instanceof Error ? err.message : String(err)}`)
    return null
  }
}
