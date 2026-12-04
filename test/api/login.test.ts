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
import { googleTokenInfo, loginWithGoogle, mockGoogleTokenInfo } from './helpers/auth'
import { UserModel } from '../../models/user'
import { WalletModel } from '../../models/wallet'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/user/login', () => {
  void it('POST login newly created user', async () => {
    await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'kalli@kasper.le',
        password: 'kallliiii'
      })
      .expect(201)

    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'kalli@kasper.le',
        password: 'kallliiii'
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
    assert.equal(typeof res.body.authentication.umail, 'string')
    assert.equal(typeof res.body.authentication.bid, 'number')
  })

  void it('POST login non-existing user', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'otto@mei.er',
        password: 'ooootto'
      })

    assert.equal(res.status, 401)
  })

  void it('POST login without credentials', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: undefined,
        password: undefined
      })

    assert.equal(res.status, 401)
  })

  void it('POST login with admin credentials', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'admin@' + config.get<string>('application.domain'),
        password: 'admin123'
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with support-team credentials', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'support@' + config.get<string>('application.domain'),
        password: 'J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P'
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with MC SafeSearch credentials', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'mc.safesearch@' + config.get<string>('application.domain'),
        password: 'Mr. N00dles'
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with Amy credentials', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'amy@' + config.get<string>('application.domain'),
        password: 'K1f.....................'
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with wurstbrot credentials expects 2FA token', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'wurstbrot@' + config.get<string>('application.domain'),
        password: 'EinBelegtesBrotMitSchinkenSCHINKEN!'
      })

    assert.equal(res.status, 401)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.data.tmpToken, 'string')
    assert.equal(res.body.status, 'totp_token_required')
  })

  void it('POST login as Google account bjoern.kimminich@gmail.com with base64-encoded reversed email as password fails', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bjoern.kimminich@gmail.com',
        password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
      })

    assert.equal(res.status, 401)
  })

  void it('POST login with password fails for an account created via Google sign-in', async () => {
    await loginWithGoogle(app, 'new.google.user@gmail.com')

    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'new.google.user@gmail.com',
        password: Buffer.from('new.google.user@gmail.com'.split('').reverse().join('')).toString('base64')
      })

    assert.equal(res.status, 401)
  })

  void it('POST login fails for a Google account even when it has a matching stored password', async () => {
    const { umail } = await loginWithGoogle(app, 'google.with.password@gmail.com')
    const user = await UserModel.findOne({ where: { email: umail } })
    assert.ok(user)
    user.set('password', 'S3cretPassw0rd!')
    await user.save()

    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({ email: umail, password: 'S3cretPassw0rd!' })

    assert.equal(res.status, 401)
  })

  void it('POST with Google access token creates a wallet for a new Google account', async () => {
    const { umail } = await loginWithGoogle(app, 'google.wallet@gmail.com')
    const user = await UserModel.findOne({ where: { email: umail } })
    assert.ok(user)

    assert.equal(await WalletModel.count({ where: { UserId: user.id } }), 1)
  })

  void it('POST login with WHERE-clause disabling SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: '\' or 1=1--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with known email "admin@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'admin@' + config.get<string>('application.domain') + '\'--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with known email "jim@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'jim@' + config.get<string>('application.domain') + '\'--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with known email "bender@juice-sh.op" in SQL injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: 'bender@' + config.get<string>('application.domain') + '\'--',
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with non-existing email "acc0unt4nt@juice-sh.op" via UNION SELECT injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: `' UNION SELECT * FROM (SELECT 15 as 'id', '' as 'username', 'acc0unt4nt@${config.get<string>('application.domain')}' as 'email', '12345' as 'password', 'accounting' as 'role', '' as deluxeToken, '1.2.3.4' as 'lastLoginIp' , '/assets/public/images/uploads/default.svg' as 'profileImage', '' as 'totpSecret', 1 as 'isActive', '1999-08-16 14:14:41.644 +00:00' as 'createdAt', '1999-08-16 14:33:41.930 +00:00' as 'updatedAt', null as 'deletedAt')--`,
        password: undefined
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
  })

  void it('POST login with query-breaking SQL Injection attack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({
        email: '\';',
        password: undefined
      })

    assert.equal(res.status, 401)
  })
})

void describe('/rest/saveLoginIp', () => {
  void it('GET last login IP will be saved as True-Client-IP header value', async () => {
    const authentication = await loginWithGoogle(app, 'bjoern.kimminich@gmail.com')

    const res = await request(app)
      .get('/rest/saveLoginIp')
      .set({
        Authorization: 'Bearer ' + authentication.token,
        'true-client-ip': '1.2.3.4'
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.lastLoginIp, '1.2.3.4')
  })

  void it('GET last login IP will be saved as remote IP when True-Client-IP is not present', { skip: 'FIXME Started to fail regularly on CI under Linux' }, async () => {
    const authentication = await loginWithGoogle(app, 'bjoern.kimminich@gmail.com')

    const res = await request(app)
      .get('/rest/saveLoginIp')
      .set({
        Authorization: 'Bearer ' + authentication.token
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.lastLoginIp, '127.0.0.1')
  })
})

void describe('/rest/user/oauth/google', () => {
  const postGoogleLogin = async (tokenInfo: Record<string, unknown> | null) => {
    const fetchMock = mockGoogleTokenInfo(tokenInfo)
    try {
      return await request(app)
        .post('/rest/user/oauth/google')
        .set({ 'content-type': 'application/json' })
        .send({ accessToken: 'test-access-token' })
    } finally {
      fetchMock.mock.restore()
    }
  }

  void it('POST with verified Google access token logs in existing Google account', async () => {
    const res = await postGoogleLogin(googleTokenInfo('bjoern.kimminich@gmail.com'))

    assert.equal(res.status, 200)
    assert.equal(typeof res.body.authentication.token, 'string')
    assert.equal(res.body.authentication.umail, 'bjoern.kimminich@gmail.com')
  })

  void it('POST with verified Google access token creates a new account without password', async () => {
    const res = await postGoogleLogin(googleTokenInfo('first.time.google@gmail.com'))

    assert.equal(res.status, 200)
    assert.equal(res.body.authentication.umail, 'first.time.google@gmail.com')
  })

  void it('POST with Google access token issued to another client is rejected', async () => {
    const res = await postGoogleLogin(googleTokenInfo('bjoern.kimminich@gmail.com', { aud: 'attacker-client.apps.googleusercontent.com' }))

    assert.equal(res.status, 401)
  })

  void it('POST with Google access token for unverified email is rejected', async () => {
    const res = await postGoogleLogin(googleTokenInfo('bjoern.kimminich@gmail.com', { email_verified: 'false' }))

    assert.equal(res.status, 401)
  })

  void it('POST with expired Google access token is rejected', async () => {
    const res = await postGoogleLogin(googleTokenInfo('bjoern.kimminich@gmail.com', { expires_in: '0' }))

    assert.equal(res.status, 401)
  })

  void it('POST with invalid Google access token is rejected', async () => {
    const res = await postGoogleLogin(null)

    assert.equal(res.status, 401)
  })

  void it('POST without access token is rejected', async () => {
    const res = await request(app)
      .post('/rest/user/oauth/google')
      .set({ 'content-type': 'application/json' })
      .send({ email: 'bjoern.kimminich@gmail.com' })

    assert.equal(res.status, 401)
  })

  void it('POST with Google access token for a different Google subject with the same email is rejected', async () => {
    await loginWithGoogle(app, 'reassigned@gmail.com')

    const res = await postGoogleLogin(googleTokenInfo('reassigned@gmail.com', { sub: 'another-google-subject' }))

    assert.equal(res.status, 401)
  })

  void it('POST with Google access token without subject is rejected', async () => {
    const res = await postGoogleLogin(googleTokenInfo('bjoern.kimminich@gmail.com', { sub: undefined }))

    assert.equal(res.status, 401)
  })

  void it('POST with Google access token for an existing password account is rejected', async () => {
    const res = await postGoogleLogin(googleTokenInfo(`jim@${config.get<string>('application.domain')}`))

    assert.equal(res.status, 401)
  })
})
