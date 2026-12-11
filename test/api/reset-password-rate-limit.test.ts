/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function wrongResetAttempt (email: string, forwardedFor: string) {
  return await request(app)
    .post('/rest/user/reset-password')
    .set({ 'content-type': 'application/json', 'X-Forwarded-For': forwardedFor })
    .send({ email, answer: 'wrong', new: 'irrelevant', repeat: 'irrelevant' })
}

void describe('/rest/user/reset-password rate limiting', () => {
  void it('limits attempts per target account even when X-Forwarded-For changes', async () => {
    const email = 'jim@' + config.get<string>('application.domain')
    for (let i = 0; i < 10; i++) {
      const res = await wrongResetAttempt(email, `10.0.0.${i}`)
      assert.equal(res.status, 401)
    }

    const blocked = await wrongResetAttempt(email.toUpperCase(), '10.0.1.1')
    assert.equal(blocked.status, 429)

    const otherAccount = await wrongResetAttempt('bender@' + config.get<string>('application.domain'), '10.0.1.2')
    assert.equal(otherAccount.status, 401)
  })

  void it('rejects non-string emails that would otherwise count against a different account key', async () => {
    const domain = config.get<string>('application.domain')
    const res = await request(app)
      .post('/rest/user/reset-password')
      .set('content-type', 'application/json')
      .send({ email: ['bender@' + domain, 'nobody@example.com'], answer: 'wrong', new: 'irrelevant', repeat: 'irrelevant' })

    assert.equal(res.status, 401)
    assert.equal(res.text, 'Wrong answer to security question.')
  })

  void it('does not let a spoofed X-Forwarded-For header bypass the per-client limit', async () => {
    const statuses: number[] = []
    for (let i = 0; i < 100; i++) {
      const res = await wrongResetAttempt(`nobody${i}@example.com`, `192.168.${Math.floor(i / 250)}.${i % 250}`)
      statuses.push(res.status)
    }

    assert.ok(statuses.includes(429))
  })
})
