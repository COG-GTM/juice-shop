/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { authRateLimitDefaults } from '../../lib/rateLimit'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

const failedLogin = async (ip: string) => await request(app)
  .post('/rest/user/login')
  .set({ 'content-type': 'application/json', 'X-Forwarded-For': ip })
  .send({ email: 'jim@juice-sh.op', password: 'wrong' })

void describe('/rest/user/login rate limiting', () => {
  void it('does not count successful logins towards the limit', async () => {
    for (let i = 0; i < 3; i++) {
      await request(app)
        .post('/rest/user/login')
        .set({ 'content-type': 'application/json', 'X-Forwarded-For': '10.0.0.1' })
        .send({ email: 'jim@juice-sh.op', password: 'ncc-1701' })
        .expect(200)
    }
    const res = await failedLogin('10.0.0.1')
    assert.equal(res.status, 401)
    assert.equal(res.headers['x-ratelimit-remaining'], String(authRateLimitDefaults.limit as number - 1))
  })

  void it('responds with 429 once a client exceeds the failed login limit', async () => {
    const limit = authRateLimitDefaults.limit as number
    for (let i = 0; i < limit; i++) {
      const res = await failedLogin('10.0.0.2')
      assert.equal(res.status, 401)
    }
    const res = await failedLogin('10.0.0.2')
    assert.equal(res.status, 429)
  })

  void it('keeps counting other clients separately', async () => {
    const res = await failedLogin('10.0.0.3')
    assert.equal(res.status, 401)
  })
})
