/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

const jsonHeader = { 'content-type': 'application/json' }
let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function lastStatusWithSpoofedClients (path: string, body: object) {
  let status = 0
  for (let i = 1; i <= 101; i++) {
    const res = await request(app)
      .post(path)
      .set(jsonHeader)
      .set('X-Forwarded-For', `10.0.${Math.floor(i / 256)}.${i % 256}`)
      .send(body)
    status = res.status
  }
  return status
}

void describe('rate limiting', () => {
  void it('POST /rest/user/reset-password cannot be bypassed by varying X-Forwarded-For', async () => {
    const status = await lastStatusWithSpoofedClients('/rest/user/reset-password', { email: 'morty@juice-sh.op', answer: 'wrong', new: 'password', repeat: 'password' })
    assert.equal(status, 429)
  })

  void it('POST /rest/2fa/verify cannot be bypassed by varying X-Forwarded-For', async () => {
    const status = await lastStatusWithSpoofedClients('/rest/2fa/verify', { tmpToken: 'invalid', totpToken: '000000' })
    assert.equal(status, 429)
  })
})
