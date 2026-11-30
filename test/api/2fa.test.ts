/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import config from 'config'
import jwt from 'jsonwebtoken'
import { generateSync } from 'otplib'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import { UserModel } from '../../models/user'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const jsonHeader = { 'content-type': 'application/json' }

let app: Express

async function storedTotpSecret (email: string) {
  const user = await UserModel.findOne({ where: { email } })
  return user?.totpSecret
}

function getStatus (token: string) {
  return request(app)
    .get('/rest/2fa/status')
    .set({
      Authorization: 'Bearer ' + token,
      'content-type': 'application/json'
    })
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/2fa/verify', () => {
  void it('POST should return a valid authentication when a valid tmp token is passed', async () => {
    const tmpTokenWurstbrot = security.authorize({
      userId: 10,
      type: 'password_valid_needs_second_factor_token'
    })

    const totpToken = generateSync({ secret: 'IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH' })

    const res = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({
        tmpToken: tmpTokenWurstbrot,
        totpToken
      })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.authentication.token, 'string')
    assert.equal(typeof res.body.authentication.umail, 'string')
    assert.equal(typeof res.body.authentication.bid, 'number')
    assert.equal(res.body.authentication.umail, `wurstbrot@${config.get<string>('application.domain')}`)
  })

  void it('POST should fail if a invalid totp token is used', async () => {
    const tmpTokenWurstbrot = security.authorize({
      userId: 10,
      type: 'password_valid_needs_second_factor_token'
    })

    const totpToken = generateSync({ secret: 'BI6KJAURX3LL5VQI2ZBFVLUWSBYBDX4H' })

    const res = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({
        tmpToken: tmpTokenWurstbrot,
        totpToken
      })

    assert.equal(res.status, 401)
  })

  void it('POST should fail if a unsigned tmp token is used', async () => {
    const tmpTokenWurstbrot = jwt.sign({
      userId: 10,
      type: 'password_valid_needs_second_factor_token'
    }, 'this_surly_isnt_the_right_key')

    const totpToken = generateSync({ secret: 'IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH' })

    const res = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({
        tmpToken: tmpTokenWurstbrot,
        totpToken
      })

    assert.equal(res.status, 401)
  })
})

void describe('/rest/2fa/status', () => {
  void it('GET should indicate 2fa is setup for 2fa enabled users', async () => {
    const { token } = await login(app, {
      email: `wurstbrot@${config.get<string>('application.domain')}`,
      password: 'EinBelegtesBrotMitSchinkenSCHINKEN!',
      totpSecret: 'IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH'
    })

    const res = await getStatus(token)

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.setup, 'boolean')
    assert.equal(res.body.setup, true)
  })

  void it('GET should indicate 2fa is not setup for users with 2fa disabled', async () => {
    const { token } = await login(app, {
      email: `J12934@${config.get<string>('application.domain')}`,
      password: '0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB'
    })

    const res = await getStatus(token)

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.setup, 'boolean')
    assert.equal(typeof res.body.secret, 'string')
    assert.equal(typeof res.body.email, 'string')
    assert.equal(typeof res.body.setupToken, 'string')
    assert.equal(res.body.setup, false)
    assert.equal(res.body.email, `J12934@${config.get<string>('application.domain')}`)
  })

  void it('GET should return 401 when not logged in', async () => {
    const res = await request(app).get('/rest/2fa/status')

    assert.equal(res.status, 401)
  })
})

void describe('/rest/2fa/setup', () => {
  void it('POST should be able to setup 2fa for accounts without 2fa enabled', async () => {
    const email = 'fooooo1@bar.com'
    const password = '123456'
    const secret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'

    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const setupRes = await request(app)
      .post('/rest/2fa/setup')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({
        password,
        setupToken: security.authorize({
          secret,
          type: 'totp_setup_secret'
        }),
        initialToken: generateSync({ secret })
      })

    assert.equal(setupRes.status, 200)

    const statusRes = await getStatus(token)

    assert.equal(statusRes.status, 200)
    assert.equal(typeof statusRes.body.setup, 'boolean')
    assert.equal(statusRes.body.setup, true)
  })

  void it('POST should fail if the password doesnt match', async () => {
    const email = 'fooooo2@bar.com'
    const password = '123456'
    const secret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'

    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .post('/rest/2fa/setup')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({
        password: password + ' this makes the password wrong',
        setupToken: security.authorize({
          secret,
          type: 'totp_setup_secret'
        }),
        initialToken: generateSync({ secret })
      })

    assert.equal(res.status, 401)
  })

  void it('POST should fail if the initial token is incorrect', async () => {
    const email = 'fooooo3@bar.com'
    const password = '123456'
    const secret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'

    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .post('/rest/2fa/setup')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({
        password,
        setupToken: security.authorize({
          secret,
          type: 'totp_setup_secret'
        }),
        initialToken: generateSync({ secret: 'OJQOJNTB46VLWUO4TVKXIULU2WLPFQOJ' })
      })

    assert.equal(res.status, 401)
  })

  void it('POST should fail if the token is of the wrong type', async () => {
    const email = 'fooooo4@bar.com'
    const password = '123456'
    const secret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'

    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .post('/rest/2fa/setup')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({
        password,
        setupToken: security.authorize({
          secret,
          type: 'totp_setup_secret_foobar'
        }),
        initialToken: generateSync({ secret })
      })

    assert.equal(res.status, 401)
  })

  void it('POST should fail if the account has already set up 2fa', async () => {
    const email = `wurstbrot@${config.get<string>('application.domain')}`
    const password = 'EinBelegtesBrotMitSchinkenSCHINKEN!'
    const totpSecret = 'IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH'

    const { token } = await login(app, { email, password, totpSecret })

    const res = await request(app)
      .post('/rest/2fa/setup')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({
        password,
        setupToken: security.authorize({
          secret: totpSecret,
          type: 'totp_setup_secret'
        }),
        initialToken: generateSync({ secret: totpSecret })
      })

    assert.equal(res.status, 401)
  })
})

void describe('/rest/2fa/setup from a session with outdated 2fa state', () => {
  void it('POST should fail if 2fa was enabled from another session', async () => {
    const email = 'fooooosetupstale@bar.com'
    const password = '123456'
    const firstSecret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'
    const secondSecret = 'IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH'

    await register(app, { email, password })
    const { token: staleToken } = await login(app, { email, password })
    await new Promise(resolve => setTimeout(resolve, 1100))
    const { token: activeToken } = await login(app, { email, password })
    assert.notEqual(staleToken, activeToken)

    const setupFor = async (token: string, secret: string) => await request(app)
      .post('/rest/2fa/setup')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({
        password,
        setupToken: security.authorize({
          secret,
          type: 'totp_setup_secret'
        }),
        initialToken: generateSync({ secret })
      })

    assert.equal((await setupFor(activeToken, firstSecret)).status, 200)
    assert.equal((await setupFor(staleToken, secondSecret)).status, 401)
    assert.equal(await storedTotpSecret(email), firstSecret)
  })
})

void describe('/rest/2fa/disable', () => {
  void it('POST should be able to disable 2fa for account with 2fa enabled', async () => {
    const email = 'fooooodisable1@bar.com'
    const password = '123456'
    const totpSecret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'

    await register(app, { email, password, totpSecret })
    const { token } = await login(app, { email, password, totpSecret })

    const statusRes1 = await getStatus(token)
    assert.equal(statusRes1.status, 200)
    assert.equal(statusRes1.body.setup, true)

    const disableRes = await request(app)
      .post('/rest/2fa/disable')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({ password })

    assert.equal(disableRes.status, 200)

    const statusRes2 = await getStatus(token)
    assert.equal(statusRes2.status, 200)
    assert.equal(statusRes2.body.setup, false)
  })

  void it('POST should not be possible to disable 2fa without the correct password', async () => {
    const email = 'fooooodisable2@bar.com'
    const password = '123456'
    const totpSecret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'

    await register(app, { email, password, totpSecret })
    const { token } = await login(app, { email, password, totpSecret })

    const statusRes1 = await getStatus(token)
    assert.equal(statusRes1.status, 200)
    assert.equal(statusRes1.body.setup, true)

    const disableRes = await request(app)
      .post('/rest/2fa/disable')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({ password: password + ' this makes the password wrong' })

    assert.equal(disableRes.status, 401)

    const statusRes2 = await getStatus(token)
    assert.equal(statusRes2.status, 200)
    assert.equal(statusRes2.body.setup, true)
  })

  void it('POST should not accept the password of an outdated session after a password change', async () => {
    const email = 'fooooodisable3@bar.com'
    const password = '123456'
    const newPassword = '654321'
    const totpSecret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'

    await register(app, { email, password, totpSecret })
    const { token } = await login(app, { email, password, totpSecret })

    const changeRes = await request(app)
      .get(`/rest/user/change-password?current=${password}&new=${newPassword}&repeat=${newPassword}`)
      .set({ Authorization: 'Bearer ' + token })
    assert.equal(changeRes.status, 200)

    const disableRes = await request(app)
      .post('/rest/2fa/disable')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({ password })
    assert.equal(disableRes.status, 401)
    assert.equal(await storedTotpSecret(email), totpSecret)

    const retryRes = await request(app)
      .post('/rest/2fa/disable')
      .set({
        Authorization: 'Bearer ' + token,
        'content-type': 'application/json'
      })
      .send({ password: newPassword })
    assert.equal(retryRes.status, 200)
    assert.equal(await storedTotpSecret(email), '')
  })
})

void describe('2fa settings with tampered session claims', () => {
  async function forgedTokenFor (victimEmail: string, victimPassword: string, victimTotpSecret: string | undefined, attackerPassword: string) {
    const { token: victimToken } = await login(app, { email: victimEmail, password: victimPassword, totpSecret: victimTotpSecret })
    const whoamiRes = await request(app)
      .get('/rest/user/whoami')
      .set({ Cookie: 'token=' + victimToken })
    const victimId = whoamiRes.body.user.id
    assert.equal(typeof victimId, 'number')

    const forgedToken = security.authorize({
      data: { id: victimId, email: victimEmail, password: security.hash(attackerPassword), totpSecret: '', role: 'customer' }
    })
    const cacheRes = await request(app)
      .get('/rest/user/whoami')
      .set({ Cookie: 'token=' + forgedToken })
    assert.equal(cacheRes.body.user.id, victimId)

    return { forgedToken }
  }

  void it('POST /rest/2fa/disable should not trust the password hash from token claims', async () => {
    const email = 'fooooodisable4@bar.com'
    const password = '123456'
    const totpSecret = 'KDR5FXSOLNV6A5UAQYCKROSJZF7SVML7'
    await register(app, { email, password, totpSecret })

    const { forgedToken } = await forgedTokenFor(email, password, totpSecret, 'attacker')

    const disableRes = await request(app)
      .post('/rest/2fa/disable')
      .set({
        Authorization: 'Bearer ' + forgedToken,
        'content-type': 'application/json'
      })
      .send({ password: 'attacker' })
    assert.equal(disableRes.status, 401)
    assert.equal(await storedTotpSecret(email), totpSecret)
  })

  void it('POST /rest/2fa/setup should not trust the password hash from token claims', async () => {
    const email = 'fooooosetup-forged@bar.com'
    const password = '123456'
    const attackerSecret = 'ASFAKEQWSLDKFJLSDKJFFAKE7SVML7XX'
    await register(app, { email, password })

    const { forgedToken } = await forgedTokenFor(email, password, undefined, 'attacker')

    const setupRes = await request(app)
      .post('/rest/2fa/setup')
      .set({
        Authorization: 'Bearer ' + forgedToken,
        'content-type': 'application/json'
      })
      .send({
        password: 'attacker',
        setupToken: security.authorize({
          secret: attackerSecret,
          type: 'totp_setup_secret'
        }),
        initialToken: generateSync({ secret: attackerSecret })
      })
    assert.equal(setupRes.status, 401)
    assert.equal(await storedTotpSecret(email), '')
  })
})
