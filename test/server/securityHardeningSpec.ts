/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import crypto from 'node:crypto'
import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { Sequelize } from 'sequelize'
// @ts-expect-error FIXME no typescript definitions for z85 :(
import z85 from 'z85'
import * as security from '../../lib/insecurity'
import * as utils from '../../lib/utils'
import { UserModel, UserModelInit } from '../../models/user'
import { performRedirect } from '../../routes/redirect'

const expect = chai.expect
chai.use(sinonChai)

const base64url = (input: string | Buffer) => Buffer.from(input).toString('base64url')
const settle = async () => { await new Promise(resolve => setTimeout(resolve, 50)) }

async function runMiddleware (middleware: any, req: any) {
  const next = sinon.spy()
  const res = { cookie: sinon.spy(), status: sinon.stub().returnsThis(), json: sinon.spy(), send: sinon.spy(), set: sinon.spy(), setHeader: sinon.spy(), end: sinon.spy() }
  try {
    await middleware(req, res, next)
  } catch (err) {
    next(err)
  }
  await settle()
  return { next, res }
}

function unsignedToken (payload: object) {
  return `${base64url(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${base64url(JSON.stringify(payload))}.`
}

function hmacSignedToken (payload: object, key: string) {
  const unsigned = `${base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${base64url(JSON.stringify(payload))}`
  return `${unsigned}.${crypto.createHmac('sha256', key).update(unsigned).digest('base64url')}`
}

const adminPayload = { data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' }, iat: Math.floor(Date.now() / 1000) }

describe('security hardening', () => {
  describe('JWT verification', () => {
    it('rejects unsigned tokens with alg "none"', () => {
      expect(security.verify(unsignedToken(adminPayload))).to.equal(false)
    })

    it('rejects HS256 tokens signed with the RSA public key', () => {
      expect(security.verify(hmacSignedToken(adminPayload, security.publicKey))).to.equal(false)
    })

    it('accepts tokens issued by authorize()', () => {
      expect(security.verify(security.authorize(adminPayload))).to.equal(true)
    })

    it('isAuthorized() middleware rejects an unsigned token', async () => {
      const { next } = await runMiddleware(security.isAuthorized(), { headers: { authorization: `Bearer ${unsignedToken(adminPayload)}` } })
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })

    it('isAuthorized() middleware rejects an HS256 token signed with the public key', async () => {
      const { next } = await runMiddleware(security.isAuthorized(), { headers: { authorization: `Bearer ${hmacSignedToken(adminPayload, security.publicKey)}` } })
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })

    it('isAuthorized() middleware accepts a token issued by authorize()', async () => {
      const { next } = await runMiddleware(security.isAuthorized(), { headers: { authorization: `Bearer ${security.authorize(adminPayload)}` } })
      expect(next).to.have.been.calledOnceWithExactly()
    })

    it('updateAuthenticatedUsers() does not register an HS256 token signed with the public key', async () => {
      const token = hmacSignedToken(adminPayload, security.publicKey)
      await runMiddleware(security.updateAuthenticatedUsers(), { cookies: {}, headers: { authorization: `Bearer ${token}` } })
      expect(security.authenticatedUsers.get(token)).to.equal(undefined)
    })
  })

  describe('JWT signing key', () => {
    it('does not verify tokens with the key pair committed to the repository', () => {
      expect(security.publicKey.trim()).to.not.equal(fs.readFileSync('encryptionkeys/jwt.pub', 'utf8').trim())
    })
  })

  describe('denyAll()', () => {
    afterEach(() => { sinon.restore() })

    it('does not derive its secret from Math.random()', async () => {
      const predictableRandom = crypto.randomInt(1, 1000000) / 1000000
      sinon.stub(Math, 'random').returns(predictableRandom)
      const middleware = security.denyAll()
      const { next } = await runMiddleware(middleware, { headers: { authorization: `Bearer ${hmacSignedToken(adminPayload, String(predictableRandom))}` } })
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })
  })

  describe('login token payload', () => {
    it('does not carry the password hash or TOTP secret', () => {
      const token = security.authorize({ status: 'success', data: { id: 1, email: 'a@b.c', role: 'customer', password: crypto.randomBytes(16).toString('hex'), totpSecret: crypto.randomBytes(10).toString('hex') } })
      const payload: any = security.decode(token)
      expect(payload.data.email).to.equal('a@b.c')
      expect(payload.data).to.not.have.property('password')
      expect(payload.data).to.not.have.property('totpSecret')
    })
  })

  describe('session expiry', () => {
    it('updateFrom() keeps the session bound to the token expiry instead of extending it', () => {
      const token = security.authorize({ data: { id: 4713, email: 'expiry@juice-sh.op' } })
      security.authenticatedUsers.updateFrom({ headers: { authorization: `Bearer ${token}` } } as any, { data: { id: 4713 } } as any)
      expect(security.authenticatedUsers.tokenMap.get(token)?.expiresAt).to.equal(security.decode(token).exp)
    })

    it('updateFrom() does not revive a session whose token has already expired', () => {
      const clock = sinon.useFakeTimers({ now: Date.now(), toFake: ['Date'] })
      try {
        const token = security.authorize({ data: { id: 4714, email: 'expired@juice-sh.op' } })
        clock.tick(7 * 60 * 60 * 1000)
        security.authenticatedUsers.updateFrom({ headers: { authorization: `Bearer ${token}` } } as any, { data: { id: 4714 } } as any)
        expect(security.authenticatedUsers.get(token)).to.equal(undefined)
      } finally {
        clock.restore()
      }
    })
  })

  describe('session cookie', () => {
    it('updateAuthenticatedUsers() issues the token cookie as Secure and SameSite=Lax', async () => {
      const token = security.authorize({ data: { id: 4711, email: 'cookie@juice-sh.op' } })
      const { res } = await runMiddleware(security.updateAuthenticatedUsers(), { cookies: {}, headers: { authorization: `Bearer ${token}` } })
      const tokenCookie = res.cookie.getCalls().find((call: any) => call.args[0] === 'token')
      expect(tokenCookie?.args[1]).to.equal(token)
      expect(tokenCookie?.args[2]).to.include({ secure: true, sameSite: 'lax', path: '/' })
    })

    it('updateAuthenticatedUsers() re-issues an already known token with the same flags', async () => {
      const token = security.authorize({ data: { id: 4712, email: 'cookie2@juice-sh.op' } })
      security.authenticatedUsers.put(token, { data: { id: 4712 } } as any)
      const { res } = await runMiddleware(security.updateAuthenticatedUsers(), { cookies: { token }, headers: {} })
      const tokenCookie = res.cookie.getCalls().find((call: any) => call.args[0] === 'token')
      expect(tokenCookie?.args[2]).to.include({ secure: true, sameSite: 'lax' })
    })

    it('updateAuthenticatedUsers() sets no cookie for a forged token', async () => {
      const token = hmacSignedToken(adminPayload, security.publicKey)
      const { res } = await runMiddleware(security.updateAuthenticatedUsers(), { cookies: {}, headers: { authorization: `Bearer ${token}` } })
      expect(res.cookie.called).to.equal(false)
    })
  })

  describe('authenticatedUsers', () => {
    it('does not resolve inherited object properties as tokens', () => {
      expect(security.authenticatedUsers.get('constructor')).to.equal(undefined)
      expect(security.authenticatedUsers.get('__proto__')).to.equal(undefined)
      expect(security.authenticatedUsers.get('toString')).to.equal(undefined)
    })

    it('does not let a token named "__proto__" pollute the session table', () => {
      security.authenticatedUsers.put('__proto__', { data: { id: 4242 } as unknown as UserModel })
      expect(security.authenticatedUsers.get('some-unknown-token')).to.equal(undefined)
      expect(({} as any).data).to.equal(undefined)
    })

    it('forgets sessions whose expiry has passed', () => {
      security.authenticatedUsers.put('expired-token', { data: { id: 4243 } as unknown as UserModel, exp: Math.floor(Date.now() / 1000) - 60 })
      expect(security.authenticatedUsers.get('expired-token')).to.equal(undefined)
    })

    it('forgets sessions without an expiry once the token lifetime has passed', () => {
      const clock = sinon.useFakeTimers({ now: Date.now(), toFake: ['Date'] })
      try {
        security.authenticatedUsers.put('long-lived-token', { data: { id: 4244 } as unknown as UserModel })
        clock.tick(6 * 60 * 60 * 1000 + 1000)
        expect(security.authenticatedUsers.get('long-lived-token')).to.equal(undefined)
      } finally {
        clock.restore()
      }
    })
  })

  describe('coupons', () => {
    const currentMonth = utils.toMMMYY(new Date())

    it('rejects a coupon forged by Z85-encoding the plain coupon format', () => {
      expect(security.discountFromCoupon(z85.encode(`${currentMonth}-99`))).to.equal(undefined)
    })

    it('rejects a forged coupon with a discount above 100 percent', () => {
      expect(security.discountFromCoupon(z85.encode(`${currentMonth}-999`))).to.equal(undefined)
    })

    it('accepts coupons issued by generateCoupon()', () => {
      expect(security.discountFromCoupon(security.generateCoupon(10))).to.equal(10)
    })

    it('issues URL-safe coupons that survive the coupon route decoding them again', () => {
      for (let discount = 1; discount <= 99; discount++) {
        const coupon = security.generateCoupon(discount)
        expect(coupon).to.match(/^[A-Za-z0-9_-]+$/)
        expect(security.discountFromCoupon(decodeURIComponent(coupon))).to.equal(discount)
      }
    })

    it('issues coupons that fit the 10-character checkout coupon field', () => {
      for (let discount = 1; discount <= 99; discount++) {
        expect(security.generateCoupon(discount)).to.have.lengthOf(10)
      }
    })

    it('issues a redeemable coupon for a fractional discount, rounded down', () => {
      expect(security.discountFromCoupon(security.generateCoupon(12.5))).to.equal(12)
    })

    it('never issues a valid coupon for a discount outside 1 to 99 percent', () => {
      for (const discount of [0, 100, 300, -5, NaN]) {
        expect(security.discountFromCoupon(security.generateCoupon(discount))).to.equal(undefined)
      }
    })

    it('rejects coupons issued for another month', () => {
      expect(security.discountFromCoupon(security.generateCoupon(10, new Date(2001, 0, 1)))).to.equal(undefined)
    })
  })

  describe('sanitizeSecure()', () => {
    it('bounds the length of the input it processes', () => {
      expect(security.sanitizeSecure('a'.repeat(100000)).length).to.be.at.most(10000)
    })

    it('still strips nested script payloads', () => {
      expect(security.sanitizeSecure('Bla<<script>Foo</script>iframe src="javascript:alert(`xss`)">Blubb')).to.not.match(/<iframe|<script/i)
    })
  })

  describe('password hashing', () => {
    it('does not use unsalted MD5', () => {
      expect(security.hash('admin123')).to.not.equal(crypto.createHash('md5').update('admin123').digest('hex'))
    })

    it('is deterministic for the same input so credentials can be compared', () => {
      expect(security.hash('admin123')).to.equal(security.hash('admin123'))
      expect(security.hash('admin123')).to.not.equal(security.hash('admin124'))
    })
  })

  describe('security answer HMAC', () => {
    it('does not use the HMAC key that was hard-coded in the source', () => {
      expect(security.hmac('admin123')).to.not.equal('6be13e2feeada221f29134db71c0ab0be0e27eccfc0fb436ba4096ba73aafb20')
    })
  })

  describe('User model', () => {
    before(async () => {
      UserModelInit(new Sequelize('sqlite::memory:', { logging: false }))
    })

    it('does not store passwords as unsalted MD5', () => {
      const clearText = crypto.randomBytes(8).toString('hex')
      const user = UserModel.build({ password: clearText })
      expect(user.getDataValue('password')).to.not.equal(crypto.createHash('md5').update(clearText).digest('hex'))
      expect(user.getDataValue('password')).to.equal(security.hash(clearText))
    })

    it('encrypts the TOTP secret at rest and decrypts it on read', () => {
      const totpSecret = crypto.randomBytes(10).toString('hex').toUpperCase()
      const user = UserModel.build({ totpSecret })
      expect(user.getDataValue('totpSecret')).to.not.contain(totpSecret)
      expect(user.totpSecret).to.equal(totpSecret)
    })

    it('keeps an empty TOTP secret empty', () => {
      const user = UserModel.build({ totpSecret: '' })
      expect(user.getDataValue('totpSecret')).to.equal('')
      expect(user.totpSecret).to.equal('')
    })
  })

  describe('redirect allowlist', () => {
    it('rejects a URL that only contains an allowlisted URL', () => {
      expect(security.isRedirectAllowed('https://evil.example/?x=https://github.com/juice-shop/juice-shop')).to.equal(false)
      expect(security.isRedirectAllowed('https://github.com/juice-shop/juice-shop.evil.example')).to.equal(false)
      expect(security.isRedirectAllowed('http://kimminich.de?to=https://github.com/juice-shop/juice-shop')).to.equal(false)
    })

    it('accepts exactly the allowlisted URLs', () => {
      for (const url of security.redirectAllowlist) {
        expect(security.isRedirectAllowed(url)).to.equal(true)
      }
    })

    it('/redirect refuses a smuggled target', () => {
      const req: any = { query: { to: 'https://evil.example/?x=https://github.com/juice-shop/juice-shop' } }
      const res: any = { redirect: sinon.spy(), status: sinon.spy() }
      const next = sinon.spy()
      performRedirect()(req, res, next)
      expect(res.redirect.called).to.equal(false)
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })

    it('/redirect refuses a "to" parameter given more than once', () => {
      const req: any = { query: { to: ['https://evil.example/', 'https://github.com/juice-shop/juice-shop'] } }
      const res: any = { redirect: sinon.spy(), status: sinon.spy() }
      const next = sinon.spy()
      performRedirect()(req, res, next)
      expect(res.redirect.called).to.equal(false)
    })
  })
})
