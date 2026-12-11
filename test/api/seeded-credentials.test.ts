/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, afterEach, mock } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { loadStaticUserData } from '../../data/staticData'
import { seededPassword } from '../../lib/seededCredentials'
import { UserModel } from '../../models/user'
import { WalletModel } from '../../models/wallet'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

afterEach(() => {
  mock.restoreAll()
})

function emailDerivedPassword (email: string) {
  return Buffer.from(email.split('').reverse().join('')).toString('base64')
}

function mockGoogleTokenInfo (tokenInfo: Record<string, unknown>) {
  return mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify(tokenInfo), { status: 200, headers: { 'content-type': 'application/json' } }))
}

void describe('Seeded user credentials', () => {
  void it('are not shipped as passwords or security answers in the static user data', async () => {
    const users = await loadStaticUserData()
    for (const user of users) {
      assert.equal('password' in user, false, `${user.key} has a password in users.yml`)
      if (user.securityQuestion != null) {
        assert.equal('answer' in user.securityQuestion, false, `${user.key} has a security answer in users.yml`)
      }
    }
  })

  void it('are generated at startup and work for the seeded admin account', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .send({ email: 'admin@' + config.get<string>('application.domain'), password: seededPassword('admin') })

    assert.equal(res.status, 200)
    assert.equal(typeof res.body.authentication.token, 'string')
  })
})

void describe('OAuth accounts', () => {
  void it('cannot be logged into with a password derived from the public email address', async () => {
    const email = 'bjoern.kimminich@gmail.com'
    const res = await request(app)
      .post('/rest/user/login')
      .send({ email, password: emailDerivedPassword(email) })

    assert.equal(res.status, 401)
  })

  void it('are created server-side with a random password on first OAuth login', async () => {
    const email = 'oauth.newcomer@example.com'
    const fetchMock = mockGoogleTokenInfo({ aud: config.get<string>('application.googleOauth.clientId'), email, email_verified: 'true' })

    const res = await request(app)
      .post('/rest/user/oauth-login')
      .send({ accessToken: 'valid-google-token' })

    assert.equal(res.status, 200)
    assert.equal(res.body.authentication.umail, email)
    assert.equal(typeof res.body.authentication.token, 'string')
    assert.ok(String(fetchMock.mock.calls[0].arguments[0]).includes('access_token=valid-google-token'))

    const passwordLogin = await request(app)
      .post('/rest/user/login')
      .send({ email, password: emailDerivedPassword(email) })
    assert.equal(passwordLogin.status, 401)
  })

  void it('get a wallet when created on first OAuth login', async () => {
    const email = 'oauth.wallet@example.com'
    mockGoogleTokenInfo({ aud: config.get<string>('application.googleOauth.clientId'), email, email_verified: 'true' })

    const res = await request(app)
      .post('/rest/user/oauth-login')
      .send({ accessToken: 'valid-google-token' })
    assert.equal(res.status, 200)

    const user = await UserModel.findOne({ where: { email } })
    assert.ok(user)
    assert.ok(await WalletModel.findOne({ where: { UserId: user.id } }))
  })

  void it('are not logged in when the access token was issued for another client', async () => {
    mockGoogleTokenInfo({ aud: 'some-other-client', email: 'bjoern.kimminich@gmail.com', email_verified: 'true' })

    const res = await request(app)
      .post('/rest/user/oauth-login')
      .send({ accessToken: 'foreign-token' })

    assert.equal(res.status, 401)
  })

  void it('are not logged in when Google rejects the access token', async () => {
    mock.method(globalThis, 'fetch', async () => new Response('{"error":"invalid_token"}', { status: 400 }))

    const res = await request(app)
      .post('/rest/user/oauth-login')
      .send({ accessToken: 'expired-token' })

    assert.equal(res.status, 401)
  })
})
