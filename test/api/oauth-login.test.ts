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
import { oauthLogin, withGoogleTokenInfo } from './helpers/auth'

let app: Express
const clientId = config.get<string>('application.googleOauth.clientId')
const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function postOAuthLogin (tokenInfo: Record<string, unknown> | null, body: Record<string, unknown> = { accessToken: 'test-access-token' }) {
  return await withGoogleTokenInfo(tokenInfo, async () => await request(app)
    .post('/rest/user/oauth-login')
    .set(jsonHeader)
    .send(body))
}

void describe('/rest/user/oauth-login', () => {
  void it('POST solves the oauthUserPassword challenge only through a verified Google login', async () => {
    const challengeSolved = async () => (await request(app).get('/api/Challenges/?key=oauthUserPasswordChallenge')).body.data[0].solved
    assert.equal(await challengeSolved(), false)

    const rejected = await postOAuthLogin({ aud: 'another-client', email: 'bjoern.kimminich@gmail.com', email_verified: 'true' })
    assert.equal(rejected.status, 401)
    assert.equal(await challengeSolved(), false)

    const accepted = await postOAuthLogin({ aud: clientId, email: 'bjoern.kimminich@gmail.com', email_verified: 'true' })
    assert.equal(accepted.status, 200)
    assert.equal(await challengeSolved(), true)
  })

  void it('POST with a verified Google token logs in the existing OAuth account', async () => {
    const res = await postOAuthLogin({ aud: clientId, email: 'bjoern.kimminich@gmail.com', email_verified: 'true' })

    assert.equal(res.status, 200)
    assert.equal(typeof res.body.authentication.token, 'string')
    assert.equal(typeof res.body.authentication.bid, 'number')
    assert.equal(res.body.authentication.umail, 'bjoern.kimminich@gmail.com')

    const whoami = await request(app)
      .get('/rest/user/whoami')
      .set({ Cookie: `token=${res.body.authentication.token}` })
    assert.equal(whoami.body.user.email, 'bjoern.kimminich@gmail.com')
  })

  void it('POST with a verified Google token for an unknown email creates an account that cannot log in with the email-derived password', async () => {
    const email = 'oauth.newcomer@gmail.com'
    const { token } = await oauthLogin(app, email)
    assert.equal(typeof token, 'string')

    const walletRes = await request(app)
      .get('/rest/wallet/balance')
      .set({ Authorization: `Bearer ${token}` })
    assert.equal(walletRes.status, 200)
    assert.equal(walletRes.body.data, 0)

    const res = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: Buffer.from(email.split('').reverse().join('')).toString('base64'), oauth: true })
    assert.equal(res.status, 401)
  })

  void it('POST without access token is rejected', async () => {
    const res = await postOAuthLogin(null, { email: 'bjoern.kimminich@gmail.com' })
    assert.equal(res.status, 400)
    assert.equal(res.body.authentication, undefined)
  })

  void it('POST with a token Google rejects is refused', async () => {
    const res = await postOAuthLogin(null)
    assert.equal(res.status, 401)
    assert.equal(res.body.authentication, undefined)
  })

  void it('POST is refused without solving errorHandlingChallenge when Google is unreachable', async () => {
    const originalFetch = globalThis.fetch
    globalThis.fetch = (async () => { throw new TypeError('fetch failed') }) as typeof fetch
    let res
    try {
      res = await request(app)
        .post('/rest/user/oauth-login')
        .set(jsonHeader)
        .send({ accessToken: 'test-access-token' })
    } finally {
      globalThis.fetch = originalFetch
    }
    assert.equal(res.status, 401)
    assert.equal(res.body.authentication, undefined)

    const challengeRes = await request(app).get('/api/Challenges/?key=errorHandlingChallenge')
    assert.equal(challengeRes.body.data[0].solved, false)
  })

  void it('POST with a token issued to another OAuth client is refused', async () => {
    const res = await postOAuthLogin({ aud: 'someone-else.apps.googleusercontent.com', email: 'bjoern.kimminich@gmail.com', email_verified: 'true' })
    assert.equal(res.status, 401)
    assert.equal(res.body.authentication, undefined)
  })

  void it('POST with a token for an unverified email is refused', async () => {
    const res = await postOAuthLogin({ aud: clientId, email: 'bjoern.kimminich@gmail.com', email_verified: 'false' })
    assert.equal(res.status, 401)
    assert.equal(res.body.authentication, undefined)
  })

  void it('POST ignores client-supplied email and uses only the email Google verified', async () => {
    const res = await postOAuthLogin({ aud: clientId, email: 'oauth.someone@gmail.com', email_verified: 'true' }, { accessToken: 'test-access-token', email: 'bjoern.kimminich@gmail.com' })
    assert.equal(res.status, 200)
    assert.equal(res.body.authentication.umail, 'oauth.someone@gmail.com')
  })
})
