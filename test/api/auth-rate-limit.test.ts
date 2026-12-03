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
const limit = authRateLimitDefaults.limit as number

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('auth route rate limiting', () => {
  void it('GET /rest/user/change-password responds with 429 once a client exceeds the limit', async () => {
    for (let i = 0; i < limit; i++) {
      await request(app)
        .get('/rest/user/change-password?new=foo&repeat=bar')
        .set('X-Forwarded-For', '10.0.1.1')
        .expect(401)
    }
    await request(app)
      .get('/rest/user/change-password?new=foo&repeat=bar')
      .set('X-Forwarded-For', '10.0.1.1')
      .expect(429)
  })

  void it('POST /rest/2fa/verify responds with 429 once a client exceeds the limit', async () => {
    for (let i = 0; i < limit; i++) {
      await request(app)
        .post('/rest/2fa/verify')
        .set('X-Forwarded-For', '10.0.1.2')
        .send({ tmpToken: 'invalid', totpToken: '123456' })
        .expect(401)
    }
    await request(app)
      .post('/rest/2fa/verify')
      .set('X-Forwarded-For', '10.0.1.2')
      .send({ tmpToken: 'invalid', totpToken: '123456' })
      .expect(429)
  })

  for (const path of ['/rest/2fa/setup', '/rest/2fa/disable']) {
    void it(`POST ${path} applies the shared limit`, async () => {
      const res = await request(app)
        .post(path)
        .set('X-Forwarded-For', '10.0.1.3')
        .send({})
      assert.equal(res.headers['x-ratelimit-limit'], String(limit))
    })
  }
})
