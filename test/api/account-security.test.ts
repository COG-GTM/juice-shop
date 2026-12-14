/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import request from 'supertest'
import config from 'config'
import yaml from 'js-yaml'
import { generateSecret, generateSync } from 'otplib'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { failedResetAttempts } from '../../routes/resetPassword'

const jsonHeader = { 'content-type': 'application/json' }
const domain = config.get<string>('application.domain')

let app: Express

function uniqueEmail (prefix: string) {
  return `${prefix}.${crypto.randomBytes(6).toString('hex')}@account-security.test`
}

async function createUserWithSecurityAnswer (answer: string, role?: string) {
  const email = uniqueEmail('recovery')
  const password = crypto.randomBytes(12).toString('hex')
  const userRes = await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send({ email, password, passwordRepeat: password, ...(role ? { role } : {}) })
  assert.equal(userRes.status, 201)
  const { token } = await login(app, { email, password })
  const answerRes = await request(app)
    .post('/api/SecurityAnswers')
    .set({ ...jsonHeader, Authorization: 'Bearer ' + token })
    .send({ UserId: userRes.body.data.id, SecurityQuestionId: 1, answer })
  assert.equal(answerRes.status, 201)
  return { email, password }
}

function resetPassword (email: string, answer: string, newPassword = crypto.randomBytes(12).toString('hex')) {
  return request(app)
    .post('/rest/user/reset-password')
    .set(jsonHeader)
    .send({ email, answer, new: newPassword, repeat: newPassword })
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('login', () => {
  void it('rejects SQL injection in the email field', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email: `admin@${domain}'--`, password: crypto.randomBytes(12).toString('hex') })

    assert.equal(res.status, 401)
  })

  void it('does not ship static passwords for the seeded support and OAuth admin accounts', () => {
    const users = yaml.load(fs.readFileSync(path.resolve('data/static/users.yml'), 'utf8')) as Array<{ email: string, password?: string }>
    for (const email of ['support', 'bjoern.kimminich@gmail.com']) {
      const user = users.find(u => u.email === email)
      assert.ok(user, `seeded user ${email} missing`)
      assert.equal(user.password, undefined)
    }
  })

  void it('seeds the testing admin account disabled', () => {
    const users = yaml.load(fs.readFileSync(path.resolve('data/static/users.yml'), 'utf8')) as Array<{ email: string, deletedFlag?: boolean }>
    const testing = users.find(u => u.email === 'testing')
    assert.ok(testing === undefined || testing.deletedFlag === true)
  })

  void it('does not leak a wallet seed phrase in seeded user data', () => {
    const source = fs.readFileSync(path.resolve('data/static/users.yml'), 'utf8')
    assert.doesNotMatch(source, /"(?:[a-z]+ ){11}[a-z]+"/)
  })

  void it('rejects a password derived from the email the way the OAuth client derives it', async () => {
    const email = uniqueEmail('oauth')
    const derivedPassword = Buffer.from(email.split('').reverse().join('')).toString('base64')
    await register(app, { email, password: derivedPassword })

    const res = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: derivedPassword })

    assert.equal(res.status, 401)
  })

  void it('does not compare login attempts against plaintext passwords in the source', () => {
    const source = fs.readFileSync(path.resolve('routes/login.ts'), 'utf8')
    assert.doesNotMatch(source, /(?<!typeof )req\.body\.password\s*===\s*'/)
  })
})

void describe('two-factor login', () => {
  void it('rejects a self-signed temporary token', async () => {
    const email = uniqueEmail('totp')
    const password = crypto.randomBytes(12).toString('hex')
    const totpSecret = generateSecret()
    const registerRes = await register(app, { email, password, totpSecret })

    const res = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({
        tmpToken: security.authorize({ userId: registerRes.body.data.id, type: 'password_valid_needs_second_factor_token' }),
        totpToken: generateSync({ secret: totpSecret })
      })

    assert.equal(res.status, 401)
  })

  void it('invalidates the temporary token after repeated wrong codes', async () => {
    const email = uniqueEmail('totp')
    const password = crypto.randomBytes(12).toString('hex')
    const totpSecret = generateSecret()
    await register(app, { email, password, totpSecret })

    const loginRes = await request(app).post('/rest/user/login').set(jsonHeader).send({ email, password })
    assert.equal(loginRes.body.status, 'totp_token_required')
    const tmpToken = loginRes.body.data.tmpToken

    const validCode = generateSync({ secret: totpSecret })
    const wrongCode = validCode === '000000' ? '111111' : '000000'
    for (let i = 0; i < 5; i++) {
      const wrong = await request(app).post('/rest/2fa/verify').set(jsonHeader).send({ tmpToken, totpToken: wrongCode })
      assert.equal(wrong.status, 401)
    }

    const res = await request(app).post('/rest/2fa/verify').set(jsonHeader).send({ tmpToken, totpToken: generateSync({ secret: totpSecret }) })
    assert.equal(res.status, 401)
  })

  void it('accepts a temporary token only once when verifications overlap', async () => {
    const email = uniqueEmail('totp')
    const password = crypto.randomBytes(12).toString('hex')
    const totpSecret = generateSecret()
    await register(app, { email, password, totpSecret })

    const loginRes = await request(app).post('/rest/user/login').set(jsonHeader).send({ email, password })
    const tmpToken = loginRes.body.data.tmpToken
    const totpToken = generateSync({ secret: totpSecret })
    const results = await Promise.all([0, 1, 2].map(async () => await request(app).post('/rest/2fa/verify').set(jsonHeader).send({ tmpToken, totpToken })))

    assert.equal(results.filter(r => r.status === 200).length, 1)
  })

  void it('rejects 2FA setup confirmed with a password that was changed after the session started', async () => {
    const { email, password } = await createUserWithSecurityAnswer('Stale Answer')
    const { token: staleToken } = await login(app, { email, password })

    const resetRes = await resetPassword(email, 'Stale Answer', crypto.randomBytes(12).toString('hex'))
    assert.equal(resetRes.status, 200)

    const totpSecret = generateSecret()
    const res = await request(app)
      .post('/rest/2fa/setup')
      .set({ ...jsonHeader, Authorization: 'Bearer ' + staleToken })
      .send({
        password,
        setupToken: security.authorize({ secret: totpSecret, type: 'totp_setup_secret' }),
        initialToken: generateSync({ secret: totpSecret })
      })

    assert.equal(res.status, 401)
  })
})

void describe('password reset', () => {
  void it('does not return the password hash or two-factor secret', async () => {
    const { email } = await createUserWithSecurityAnswer('Horst')
    const res = await resetPassword(email, 'Horst')

    assert.equal(res.status, 200)
    assert.equal(res.body.user?.password, undefined)
    assert.equal(res.body.user?.totpSecret, undefined)
  })

  void it('locks the account after repeated wrong answers, independent of the client address', async () => {
    const { email } = await createUserWithSecurityAnswer('Correct Answer')
    for (let i = 0; i < 5; i++) {
      const wrong = await resetPassword(email, `wrong ${i}`).set('X-Forwarded-For', `10.0.0.${i + 1}`)
      assert.equal(wrong.status, 401)
    }

    const res = await resetPassword(email, 'Correct Answer').set('X-Forwarded-For', '10.0.0.99')
    assert.equal(res.status, 429)
  })

  void it('does not evaluate more answers than the limit when attempts overlap', async () => {
    const { email } = await createUserWithSecurityAnswer('Correct Answer')
    const results = await Promise.all(Array.from({ length: 10 }, async (_, i) => await resetPassword(email, `wrong ${i}`)))

    assert.equal(results.filter(r => r.status === 401).length, 5)
    const res = await resetPassword(email, 'Correct Answer')
    assert.equal(res.status, 429)
  })

  void it('does not let failures on a case variant of an address lock out the account', async () => {
    const { email } = await createUserWithSecurityAnswer('Correct Answer')
    for (let i = 0; i < 5; i++) {
      await resetPassword(email.toUpperCase(), `wrong ${i}`)
    }

    const res = await resetPassword(email, 'Correct Answer')
    assert.equal(res.status, 200)
  })

  void it('tracks failed attempts under a fixed-size key, whatever the address length', async () => {
    await resetPassword(`${'a'.repeat(20000)}@juice-sh.op`, 'wrong')

    assert.ok(failedResetAttempts.size > 0)
    for (const key of failedResetAttempts.keys()) assert.equal(key.length, 64)
  })

  void it('does not allow resetting an accounting account with a security answer', async () => {
    const { email } = await createUserWithSecurityAnswer('Accounting Answer', 'accounting')
    const res = await resetPassword(email, 'Accounting Answer')

    assert.equal(res.status, 401)
  })

  void it('does not allow resetting an admin account with a security answer', async () => {
    const { email } = await createUserWithSecurityAnswer('Admin Answer', 'admin')
    const res = await resetPassword(email, 'Admin Answer')

    assert.equal(res.status, 401)
  })

  void it('does not compare security answers against plaintext values in the source', () => {
    const source = fs.readFileSync(path.resolve('routes/resetPassword.ts'), 'utf8')
    assert.doesNotMatch(source, /answer\s*===\s*['"]/)
  })
})

void describe('security question lookup', () => {
  void it('answers an unknown email address the same way as a known one', async () => {
    const res = await request(app).get('/rest/user/security-question?email=nobody@unknown-us.er')

    assert.equal(res.status, 200)
    assert.equal(typeof res.body.question?.question, 'string')
  })

  void it('does not derive decoy questions from the published HMAC key', () => {
    const source = fs.readFileSync(path.resolve('routes/securityQuestion.ts'), 'utf8')
    assert.doesNotMatch(source, /security\.hmac/)
  })
})

void describe('whoami', () => {
  void it('never returns the password hash or two-factor secret, and does not serve JSONP', async () => {
    const email = uniqueEmail('whoami')
    const password = crypto.randomBytes(12).toString('hex')
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .get('/rest/user/whoami?fields=id,email,password,totpSecret&callback=steal')
      .set({ Cookie: `token=${token}` })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.user.email, email)
    assert.equal(res.body.user.password, undefined)
    assert.equal(res.body.user.totpSecret, undefined)
  })
})

void describe('change password', () => {
  void it('rejects passwords sent in the URL', async () => {
    const email = uniqueEmail('change')
    const password = crypto.randomBytes(12).toString('hex')
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .post(`/rest/user/change-password?current=${password}&new=foobar1&repeat=foobar1`)
      .set({ Authorization: 'Bearer ' + token })
      .send({ current: password, new: 'foobar1', repeat: 'foobar1' })

    assert.notEqual(res.status, 200)
    await login(app, { email, password })
  })

  void it('requires the current password', async () => {
    const email = uniqueEmail('change')
    const password = crypto.randomBytes(12).toString('hex')
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .post('/rest/user/change-password')
      .set({ ...jsonHeader, Authorization: 'Bearer ' + token })
      .send({ new: 'foobar1', repeat: 'foobar1' })

    assert.equal(res.status, 401)
  })

  void it('does not return the password hash or two-factor secret', async () => {
    const email = uniqueEmail('change')
    const password = crypto.randomBytes(12).toString('hex')
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .post('/rest/user/change-password')
      .set({ ...jsonHeader, Authorization: 'Bearer ' + token })
      .send({ current: password, new: 'foobar1', repeat: 'foobar1' })

    assert.equal(res.status, 200)
    assert.equal(res.body.user?.password, undefined)
    assert.equal(res.body.user?.totpSecret, undefined)
  })
})

void describe('save login IP', () => {
  void it('does not return the password hash or two-factor secret', async () => {
    const email = uniqueEmail('loginip')
    const password = crypto.randomBytes(12).toString('hex')
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .get('/rest/saveLoginIp')
      .set({ Authorization: 'Bearer ' + token, 'true-client-ip': '1.2.3.4' })

    assert.equal(res.status, 200)
    assert.equal(res.body.lastLoginIp, '1.2.3.4')
    assert.equal(res.body.password, undefined)
    assert.equal(res.body.totpSecret, undefined)
  })
})

void describe('username change', () => {
  let cookie: string

  before(async () => {
    const email = uniqueEmail('profile')
    const password = crypto.randomBytes(12).toString('hex')
    await register(app, { email, password })
    const { token } = await login(app, { email, password })
    cookie = `token=${token}`
  })

  void it('rejects a cross-site request', async () => {
    const res = await request(app)
      .post('/profile')
      .set('Cookie', cookie)
      .set('Origin', 'https://attacker.example')
      .field('username', 'csrf')
      .redirects(0)

    assert.equal(res.status, 403)
  })

  void it('rejects an origin that only contains an allowed host as a substring', async () => {
    const res = await request(app)
      .post('/profile')
      .set('Cookie', cookie)
      .set('Origin', 'https://attacker.example')
      .set('Referer', 'https://attacker.example/?://htmledit.squarefree.com')
      .field('username', 'csrf')
      .redirects(0)

    assert.equal(res.status, 403)
  })

  void it('re-issues the session cookie with secure and sameSite flags, readable by logout', async () => {
    const agent = request(app)
    const res = await agent
      .post('/profile')
      .set('Cookie', cookie)
      .set('Host', '127.0.0.1')
      .set('Origin', 'http://127.0.0.1')
      .field('username', 'sameorigin')
      .redirects(0)

    assert.equal(res.status, 302)
    const setCookie = ([] as string[]).concat(res.headers['set-cookie'] ?? []).find(c => c.startsWith('token='))
    assert.ok(setCookie)
    assert.doesNotMatch(setCookie, /HttpOnly/i)
    assert.match(setCookie, /Secure/i)
    assert.match(setCookie, /SameSite=Strict/i)
  })
})
