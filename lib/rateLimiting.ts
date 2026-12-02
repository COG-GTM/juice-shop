/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request } from 'express'
import { rateLimit } from 'express-rate-limit'
import * as security from './insecurity'

const windowMs = 5 * 60 * 1000
const max = 100

type AccountResolver = (req: Request) => string | undefined

export const perIp = (options: { skipSuccessfulRequests?: boolean } = {}) => rateLimit({ windowMs, max, ...options })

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
  return typeof userId === 'number' || typeof userId === 'string' ? `user:${userId}` : undefined
}

export const accountByAuthenticatedUser: AccountResolver = (req) => {
  const userId = security.authenticatedUsers.from(req)?.data?.id
  return userId != null ? `user:${userId}` : undefined
}
