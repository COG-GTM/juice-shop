/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import Hashids from 'hashids/cjs'

export type ContinueCodeType = 'challenges' | 'findIt' | 'fixIt'

const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'
const signatureLength = 32

const secret = process.env.JUICE_SHOP_CONTINUE_CODE_SECRET !== undefined && process.env.JUICE_SHOP_CONTINUE_CODE_SECRET !== ''
  ? process.env.JUICE_SHOP_CONTINUE_CODE_SECRET
  : crypto.randomBytes(32).toString('hex')

const hmac = (data: string) => crypto.createHmac('sha256', secret).update(data).digest('hex')

const hashids: Record<ContinueCodeType, Hashids> = {
  challenges: new Hashids(hmac('salt:challenges'), 60, alphabet),
  findIt: new Hashids(hmac('salt:findIt'), 60, alphabet),
  fixIt: new Hashids(hmac('salt:fixIt'), 60, alphabet)
}

const sign = (type: ContinueCodeType, payload: string) => hmac(`signature:${type}:${payload}`).substring(0, signatureLength)

export function encode (type: ContinueCodeType, ids: number[]): string | undefined {
  if (ids.length === 0) return undefined
  const payload = hashids[type].encode(ids)
  return payload + sign(type, payload)
}

export function decode (type: ContinueCodeType, continueCode: string): number[] {
  if (continueCode.length <= signatureLength) return []
  const payload = continueCode.slice(0, -signatureLength)
  const signature = Buffer.from(continueCode.slice(-signatureLength))
  const expected = Buffer.from(sign(type, payload))
  if (signature.length !== expected.length || !crypto.timingSafeEqual(signature, expected)) return []
  return hashids[type].decode(payload).map(Number)
}
