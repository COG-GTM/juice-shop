/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'

const configuredSecret = process.env.JUICE_SHOP_SEED_SECRET
const seedSecret = configuredSecret != null && configuredSecret !== '' ? configuredSecret : crypto.randomBytes(32).toString('hex')

export function seededPassword (userKey: string) {
  return crypto.createHmac('sha256', seedSecret).update(`password:${userKey}`).digest('base64url')
}

export function seededSecurityAnswer (userKey: string) {
  return crypto.createHmac('sha256', seedSecret).update(`answer:${userKey}`).digest('base64url')
}
