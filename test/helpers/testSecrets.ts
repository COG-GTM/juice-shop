/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'

if (!process.env.JWT_PRIVATE_KEY && !process.env.JWT_PRIVATE_KEY_FILE) {
  process.env.JWT_PRIVATE_KEY = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' }
  }).privateKey
}
if (!process.env.DELUXE_TOKEN_SECRET && !process.env.DELUXE_TOKEN_SECRET_FILE) {
  process.env.DELUXE_TOKEN_SECRET = crypto.randomBytes(32).toString('hex')
}
