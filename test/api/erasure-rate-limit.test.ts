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
import { login } from './helpers/auth'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/dataerasure rate limit', () => {
  void it('POST without a valid session does not consume the failed attempt quota', async () => {
    for (let i = 0; i < 11; i++) {
      const res = await request(app)
        .post('/dataerasure/')
        .send({ email: 'bjoern@owasp.org', securityAnswer: 'wrong' })
      assert.notEqual(res.status, 429)
    }
  })

  void it('POST is blocked after ten failed attempts for the same user, even in a new session', async () => {
    const { token } = await login(app, { email: 'bjoern@owasp.org', password: 'kitten lesser pooch karate buffoon indoors' })

    for (let i = 0; i < 10; i++) {
      const res = await request(app)
        .post('/dataerasure/')
        .set({ Cookie: 'token=' + token })
        .send({ email: 'bjoern@owasp.org', securityAnswer: 'wrong' + i })
      assert.equal(res.status, 401)
    }

    const { token: newSessionToken } = await login(app, { email: 'bjoern@owasp.org', password: 'kitten lesser pooch karate buffoon indoors' })
    const res = await request(app)
      .post('/dataerasure/')
      .set({ Cookie: 'token=' + newSessionToken })
      .send({ email: 'bjoern@owasp.org', securityAnswer: 'Zaya' })
    assert.equal(res.status, 429)
  })

  void it('POST quota of one user does not block other users from the same IP', async () => {
    const email = 'jim@' + config.get<string>('application.domain')
    const { token } = await login(app, { email, password: 'ncc-1701' })

    const res = await request(app)
      .post('/dataerasure/')
      .set({ Cookie: 'token=' + token })
      .send({ email, securityAnswer: 'wrong' })
    assert.equal(res.status, 401)
  })

  void it('POST errors after a verified answer do not consume the failed attempt quota', async () => {
    const email = 'morty@' + config.get<string>('application.domain')
    const { token } = await login(app, { email, password: 'focusOnScienceMorty!focusOnScience' })

    for (let i = 0; i < 11; i++) {
      const res = await request(app)
        .post('/dataerasure/')
        .set({ Cookie: 'token=' + token })
        .send({ email, securityAnswer: '5N0wb41L', layout: '../ftp/legal.md' })
      assert.equal(res.status, 500)
    }
  })
})
