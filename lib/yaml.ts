/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import yaml from 'js-yaml'
import logger from './logger'

export const MAX_YAML_LENGTH = 1_000_000

export interface SafeLoadOptions {
  maxLength?: number
  filename?: string
}

// DEFAULT_SCHEMA of js-yaml 4 has no !!js/* types, so documents cannot instantiate functions, regexps or undefined
export function safeLoad (content: string, { maxLength = MAX_YAML_LENGTH, filename }: SafeLoadOptions = {}): unknown {
  if (typeof content !== 'string') {
    throw new TypeError('YAML content must be a string')
  }
  if (content.length > maxLength) {
    throw new Error(`YAML document exceeds the maximum allowed length of ${maxLength} characters`)
  }
  return yaml.load(content, { schema: yaml.DEFAULT_SCHEMA, filename })
}

// UTF-8 needs at most 4 bytes per character, so larger files cannot be within maxLength
function readYamlFile (file: string, maxLength = MAX_YAML_LENGTH): string {
  if (fs.statSync(file).size > maxLength * 4) {
    throw new Error(`YAML document exceeds the maximum allowed length of ${maxLength} characters`)
  }
  return fs.readFileSync(file, 'utf8')
}

export function safeLoadFile (file: string, options: SafeLoadOptions = {}): unknown {
  return safeLoad(readYamlFile(file, options.maxLength), { filename: path.basename(file), ...options })
}

export interface CodingChallengeFixInfo {
  id: number
  explanation: string
}

export interface CodingChallengeInfo {
  fixes: CodingChallengeFixInfo[]
  hints?: string[]
}

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype

export function parseCodingChallengeInfo (content: string, filename?: string): CodingChallengeInfo {
  const info = safeLoad(content, { filename }) ?? {}
  if (!isPlainObject(info)) {
    throw new Error(`Invalid coding challenge info${filename ? ' in ' + filename : ''}: expected a mapping`)
  }
  const fixes = info.fixes ?? []
  const hints = info.hints ?? undefined
  if (!Array.isArray(fixes) || !fixes.every(fix => isPlainObject(fix) && Number.isInteger(fix.id) && typeof fix.explanation === 'string')) {
    throw new Error(`Invalid coding challenge info${filename ? ' in ' + filename : ''}: "fixes" must be a list of { id: number, explanation: string }`)
  }
  if (hints !== undefined && (!Array.isArray(hints) || !hints.every(hint => typeof hint === 'string'))) {
    throw new Error(`Invalid coding challenge info${filename ? ' in ' + filename : ''}: "hints" must be a list of strings`)
  }
  return {
    fixes: fixes.map(({ id, explanation }) => ({ id: id as number, explanation: explanation as string })),
    ...(hints !== undefined && { hints: [...hints] })
  }
}

const CODING_CHALLENGE_INFO_SUFFIX = '.info.yml'
let codingChallengeInfos: Map<string, CodingChallengeInfo> | undefined

export function loadCodingChallengeInfos (dir = './data/static/codefixes'): Map<string, CodingChallengeInfo> {
  const infos = new Map<string, CodingChallengeInfo>()
  if (!fs.existsSync(dir)) return infos
  for (const file of fs.readdirSync(dir)) {
    if (file.endsWith(CODING_CHALLENGE_INFO_SUFFIX)) {
      const key = file.slice(0, -CODING_CHALLENGE_INFO_SUFFIX.length)
      try {
        infos.set(key, parseCodingChallengeInfo(readYamlFile(path.join(dir, file)), file))
      } catch (error) {
        const reason = error instanceof Error ? error.message : String(error)
        logger.warn(`Coding challenge info ${file} could not be loaded: ${reason}`.replace(/[\r\n]+/g, ' '))
      }
    }
  }
  return infos
}

export function getCodingChallengeInfo (key: string): CodingChallengeInfo | undefined {
  codingChallengeInfos ??= loadCodingChallengeInfos()
  return codingChallengeInfos.get(key)
}
