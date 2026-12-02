/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { isIPv6 } from 'node:net'
import { type Request } from 'express'
import { rateLimit } from 'express-rate-limit'
import * as security from './insecurity'

const windowMs = 5 * 60 * 1000
const max = 100

type AccountResolver = (req: Request) => string | undefined

export const ipKey = (ip: string) => {
  if (!isIPv6(ip)) return ip
  const [head, tail] = ip.split('%')[0].split('::')
  const headGroups = head ? head.split(':') : []
  const tailGroups = tail ? tail.split(':') : []
  const groupCount = [...headGroups, ...tailGroups].reduce((count, group) => count + (group.includes('.') ? 2 : 1), 0)
  const groups = tail === undefined ? headGroups : [...headGroups, ...Array(8 - groupCount).fill('0'), ...tailGroups]
  const hextets = groups.map(group => group.includes('.') ? group : parseInt(group, 16).toString(16))
  if (hextets.slice(0, 5).every(group => group === '0') && hextets[5] === 'ffff') return ip
  return `${hextets.slice(0, 4).join(':')}::/64`
}

export const perIp = (options: { skipSuccessfulRequests?: boolean } = {}) => rateLimit({
  windowMs,
  max,
  keyGenerator: (req: Request) => ipKey(req.ip ?? ''),
  ...options
})

export const perAccount = (accountOf: AccountResolver) => rateLimit({
  windowMs,
  max,
  skipSuccessfulRequests: true,
  skip: (req: Request) => accountOf(req) === undefined,
  keyGenerator: (req: Request) => `account:${accountOf(req)}`
})

export const accountByEmail: AccountResolver = (req) => {
  const email = req.body?.email
  if (email === undefined) return undefined
  return typeof email === 'string' ? `email:${email}` : 'email:non-string'
}

export const accountBySecondFactorToken: AccountResolver = (req) => {
  const tmpToken = req.body?.tmpToken
  if (typeof tmpToken !== 'string') return undefined
  let userId
  try {
    userId = security.decode(tmpToken)?.userId
  } catch {
    return undefined
  }
  if (typeof userId === 'string' && userId.trim() !== '' && Number.isFinite(Number(userId))) return `user:${Number(userId)}`
  return typeof userId === 'number' || typeof userId === 'string' ? `user:${userId}` : undefined
}

export const accountByAuthenticatedUser: AccountResolver = (req) => {
  const userId = security.authenticatedUsers.from(req)?.data?.id
  return userId != null ? `user:${userId}` : undefined
}
