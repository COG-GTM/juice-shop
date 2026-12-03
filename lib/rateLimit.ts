/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { rateLimit, type Options, type RateLimitRequestHandler } from 'express-rate-limit'

export const authRateLimitDefaults: Readonly<Partial<Options>> = Object.freeze({
  windowMs: 5 * 60 * 1000,
  limit: 100,
  validate: false
})

export function createRateLimiter (options: Partial<Options> = {}): RateLimitRequestHandler {
  return rateLimit({ ...authRateLimitDefaults, ...options })
}
