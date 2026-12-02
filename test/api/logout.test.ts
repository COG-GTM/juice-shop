/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/user/logout', () => {
  void it('POST logout terminates the session of the token on the server', async () => {
    const { token } = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })

    const before = await request(app)
      .get('/api/Cards')
      .set('Authorization', 'Bearer ' + token)
    assert.equal(before.status, 200)

    const res = await request(app)
      .post('/rest/user/logout')
      .set('Authorization', 'Bearer ' + token)
    assert.equal(res.status, 200)

    const cards = await request(app)
      .get('/api/Cards')
      .set('Authorization', 'Bearer ' + token)
    assert.equal(cards.status, 401)

    const wallet = await request(app)
      .get('/rest/wallet/balance')
      .set('Authorization', 'Bearer ' + token)
    assert.equal(wallet.status, 401)

    const complaints = await request(app)
      .get('/api/Complaints')
      .set('Authorization', 'Bearer ' + token)
    assert.equal(complaints.status, 401)

    const changePassword = await request(app)
      .get('/rest/user/change-password?new=hijacked&repeat=hijacked')
      .set('Authorization', 'Bearer ' + token)
    assert.equal(changePassword.status, 500)
    assert.ok(changePassword.text.includes('Error: Blocked illegal activity'))

    const whoami = await request(app)
      .get('/rest/user/whoami')
      .set('Authorization', 'Bearer ' + token)
      .set('Cookie', 'token=' + token)
    assert.equal(whoami.body.user.email, undefined)
  })

  void it('POST logout also terminates the cookie session passed in the body', async () => {
    const { token } = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })
    const { token: cookieToken } = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })

    const res = await request(app)
      .post('/rest/user/logout')
      .set('Authorization', 'Bearer ' + token)
      .set('content-type', 'application/json')
      .send({ token: cookieToken })
    assert.equal(res.status, 200)

    const cards = await request(app)
      .get('/api/Cards')
      .set('Authorization', 'Bearer ' + cookieToken)
    assert.equal(cards.status, 401)
  })

  void it('POST logout without a bearer token does not terminate the cookie session', async () => {
    const { token } = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })

    const res = await request(app)
      .post('/rest/user/logout')
      .set('Cookie', 'token=' + token)
    assert.equal(res.status, 200)
    assert.equal(res.headers['set-cookie'], undefined)

    const cards = await request(app)
      .get('/api/Cards')
      .set('Authorization', 'Bearer ' + token)
    assert.equal(cards.status, 200)
  })

  void it('POST logout without a token succeeds', async () => {
    const res = await request(app)
      .post('/rest/user/logout')
    assert.equal(res.status, 200)
  })
})

void describe('/api/Cards', () => {
  void it('GET is rejected for built-in object property names as token', async () => {
    const res = await request(app)
      .get('/api/Cards')
      .set('Authorization', 'Bearer __proto__')
    assert.equal(res.status, 401)
  })
})
