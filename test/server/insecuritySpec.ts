/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// @ts-expect-error FIXME no typescript definitions for z85 :(
import z85 from 'z85'
import chai from 'chai'
import sinon from 'sinon'
import sinonChai from 'sinon-chai'
import * as security from '../../lib/insecurity'
import type { UserModel } from 'models/user'
import type { Request, Response } from 'express'
const expect = chai.expect
chai.use(sinonChai)

describe('insecurity', () => {
  describe('cutOffPoisonNullByte', () => {
    it('returns string unchanged if it contains no null byte', () => {
      expect(security.cutOffPoisonNullByte('file.exe.pdf')).to.equal('file.exe.pdf')
    })

    it('returns string up to null byte', () => {
      expect(security.cutOffPoisonNullByte('file.exe%00.pdf')).to.equal('file.exe')
    })
  })

  describe('userEmailFrom', () => {
    it('returns content of "x-user-email" header if present', () => {
      expect(security.userEmailFrom({ headers: { 'x-user-email': 'test@bla.blubb' } })).to.equal('test@bla.blubb')
    })

    it('returns undefined if header "x-user-email" is not present', () => {
      expect(security.userEmailFrom({ headers: {} })).to.equal(undefined)
      expect(security.userEmailFrom({})).to.equal(undefined)
    })
  })

  describe('generateCoupon', () => {
    it('returns base85-encoded month, year and discount as coupon code', () => {
      const coupon = security.generateCoupon(20, new Date('1980-01-02'))
      expect(coupon).to.equal('n<MiifFb4l')
      expect(z85.decode(coupon).toString()).to.equal('JAN80-20')
    })

    it('uses current month and year if not specified', () => {
      const coupon = security.generateCoupon(20)
      expect(coupon).to.equal(security.generateCoupon(20, new Date()))
    })

    it('does not encode day of month or time into coupon code', () => {
      const coupon = security.generateCoupon(10, new Date('December 01, 1999'))
      expect(coupon).to.equal(security.generateCoupon(10, new Date('December 01, 1999 01:00:00')))
      expect(coupon).to.equal(security.generateCoupon(10, new Date('December 02, 1999')))
      expect(coupon).to.equal(security.generateCoupon(10, new Date('December 31, 1999 23:59:59')))
    })
  })

  describe('discountFromCoupon', () => {
    it('returns undefined when not passing in a coupon code', () => {
      expect(security.discountFromCoupon(undefined)).to.equal(undefined)
    })

    it('returns undefined for malformed coupon code', () => {
      expect(security.discountFromCoupon('')).to.equal(undefined)
      expect(security.discountFromCoupon('x')).to.equal(undefined)
      expect(security.discountFromCoupon('___')).to.equal(undefined)
    })

    it('returns undefined for coupon code not according to expected pattern', () => {
      expect(security.discountFromCoupon(z85.encode('Test'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('XXX00-10'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('DEC18-999'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('DEC18-1'))).to.equal(undefined)
      expect(security.discountFromCoupon(z85.encode('DEC2018-10'))).to.equal(undefined)
    })

    it('returns undefined for expired coupon code', () => {
      expect(security.discountFromCoupon(z85.encode('SEP14-50'))).to.equal(undefined)
    })

    it('returns discount from valid coupon code', () => {
      expect(security.discountFromCoupon(security.generateCoupon(10))).to.equal(10)
      expect(security.discountFromCoupon(security.generateCoupon(99))).to.equal(99)
    })
  })

  describe('authenticatedUsers', () => {
    let token: string
    let clock: sinon.SinonFakeTimers | undefined

    beforeEach(() => {
      token = security.authorize({ data: { id: 1 } })
    })

    afterEach(() => {
      clock?.restore()
      clock = undefined
    })

    it('returns user by associated token', () => {
      security.authenticatedUsers.put(token, { data: { id: 1 } as unknown as UserModel })

      expect(security.authenticatedUsers.get(token)).to.deep.equal({ data: { id: 1 } })
    })

    it('returns undefined if no token is passed in', () => {
      expect(security.authenticatedUsers.get(undefined)).to.equal(undefined)
    })

    it('returns undefined for built-in object property names', () => {
      expect(security.authenticatedUsers.get('__proto__')).to.equal(undefined)
      expect(security.authenticatedUsers.get('constructor')).to.equal(undefined)
      expect(security.authenticatedUsers.get('toString')).to.equal(undefined)
    })

    it('does not store tokens without a valid signature', () => {
      const [header, payload] = token.split('.')
      const unsignedHeader = Buffer.from(JSON.stringify({ typ: 'JWT', alg: 'none' })).toString('base64url')
      security.authenticatedUsers.put(`${unsignedHeader}.${payload}.`, { data: { id: 1 } as unknown as UserModel })
      security.authenticatedUsers.put(`${header}.${payload}.invalid`, { data: { id: 1 } as unknown as UserModel })
      security.authenticatedUsers.put('11111', { data: { id: 1 } as unknown as UserModel })

      expect(security.authenticatedUsers.get(`${unsignedHeader}.${payload}.`)).to.equal(undefined)
      expect(security.authenticatedUsers.get(`${header}.${payload}.invalid`)).to.equal(undefined)
      expect(security.authenticatedUsers.get('11111')).to.equal(undefined)
    })

    it('issues tokens that expire after six hours', () => {
      const payload = security.decode(token)

      expect(payload.exp - payload.iat).to.equal(6 * 60 * 60)
    })

    it('drops sessions once their token has expired', () => {
      security.authenticatedUsers.put(token, { data: { id: 1 } as unknown as UserModel })
      clock = sinon.useFakeTimers({ now: Date.now() + 6 * 60 * 60 * 1000 + 1000, toFake: ['Date'] })

      expect(security.authenticatedUsers.get(token)).to.equal(undefined)
      expect(security.authenticatedUsers.tokenMap.has(token)).to.equal(false)
      expect(security.authenticatedUsers.tokenOf({ id: 1 } as unknown as UserModel)).to.equal(undefined)
    })

    it('prunes expired sessions when new sessions are stored', () => {
      security.authenticatedUsers.put(token, { data: { id: 1 } as unknown as UserModel })
      clock = sinon.useFakeTimers({ now: Date.now() + 6 * 60 * 60 * 1000 + 1000, toFake: ['Date'] })
      const newToken = security.authorize({ data: { id: 2 } })
      security.authenticatedUsers.put(newToken, { data: { id: 2 } as unknown as UserModel })

      expect(security.authenticatedUsers.tokenMap.has(token)).to.equal(false)
      expect(security.authenticatedUsers.tokenMap.has(newToken)).to.equal(true)
    })

    it('terminates sessions that were removed and refuses to store them again', () => {
      token = security.authorize({ data: { id: 4 } })
      security.authenticatedUsers.put(token, { data: { id: 4 } as unknown as UserModel })
      security.authenticatedUsers.remove(token)

      expect(security.authenticatedUsers.get(token)).to.equal(undefined)
      expect(security.authenticatedUsers.isRevoked(token)).to.equal(true)

      security.authenticatedUsers.put(token, { data: { id: 4 } as unknown as UserModel })
      expect(security.authenticatedUsers.get(token)).to.equal(undefined)
    })

    it('keeps sessions revoked when the signature is re-encoded with different unused bits', () => {
      const token = security.authorize({ data: { id: 12 } })
      const [header, payload, signature] = token.split('.')
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
      const last = alphabet[alphabet.indexOf(signature.slice(-1)) ^ 1]
      const reEncoded = `${header}.${payload}.${signature.slice(0, -1)}${last}`
      security.authenticatedUsers.put(token, { data: { id: 12 } as unknown as UserModel })
      security.authenticatedUsers.remove(token)

      expect(reEncoded).to.not.equal(token)
      expect(security.verify(reEncoded)).to.equal(true)
      expect(security.authenticatedUsers.isRevoked(reEncoded)).to.equal(true)
      security.authenticatedUsers.put(reEncoded, { data: { id: 12 } as unknown as UserModel })
      expect(security.authenticatedUsers.get(reEncoded)).to.equal(undefined)
    })

    it('issues distinct tokens for identical claims so a fresh login is not revoked by an earlier logout', () => {
      const first = security.authorize({ data: { id: 5 } })
      const second = security.authorize({ data: { id: 5 } })
      security.authenticatedUsers.put(first, { data: { id: 5 } as unknown as UserModel })
      security.authenticatedUsers.remove(first)
      security.authenticatedUsers.put(second, { data: { id: 5 } as unknown as UserModel })

      expect(first).to.not.equal(second)
      expect(security.authenticatedUsers.get(second)).to.deep.equal({ data: { id: 5 } })
    })

    it('keeps an older active session of the user when the latest one is removed', () => {
      const older = security.authorize({ data: { id: 6 } })
      const latest = security.authorize({ data: { id: 6 } })
      security.authenticatedUsers.put(older, { data: { id: 6 } as unknown as UserModel })
      security.authenticatedUsers.put(latest, { data: { id: 6 } as unknown as UserModel })
      security.authenticatedUsers.remove(latest)

      expect(security.authenticatedUsers.tokenOf({ id: 6 } as unknown as UserModel)).to.equal(older)
    })

    it('rejects expired tokens in verifyUnexpired', () => {
      const token = security.authorize({ type: 'password_valid_needs_second_factor_token' })
      expect(security.verifyUnexpired(token)).to.equal(true)
      const clock = sinon.useFakeTimers({ now: Date.now() + 6 * 60 * 60 * 1000 + 1000, toFake: ['Date'] })
      try {
        expect(security.verifyUnexpired(token)).to.equal(false)
      } finally {
        clock.restore()
      }
    })

    it('returns another active session of the user when the indexed session has expired', () => {
      const older = security.authorize({ data: { id: 7 } })
      const clock = sinon.useFakeTimers({ now: Date.now() + 3 * 60 * 60 * 1000, toFake: ['Date'] })
      try {
        const newer = security.authorize({ data: { id: 7 } })
        security.authenticatedUsers.put(newer, { data: { id: 7 } as unknown as UserModel })
        security.authenticatedUsers.put(older, { data: { id: 7 } as unknown as UserModel })
        clock.tick(3 * 60 * 60 * 1000 + 1000)

        expect(security.authenticatedUsers.tokenOf({ id: 7 } as unknown as UserModel)).to.equal(newer)
      } finally {
        clock.restore()
      }
    })

    it('prunes many expired sessions at once and keeps the remaining session of each user', () => {
      const expiring = Array.from({ length: 50 }, (_, i) => security.authorize({ data: { id: 100 + i } }))
      const clock = sinon.useFakeTimers({ now: Date.now() + 3 * 60 * 60 * 1000, toFake: ['Date'] })
      try {
        const remaining = security.authorize({ data: { id: 100 } })
        security.authenticatedUsers.put(remaining, { data: { id: 100 } as unknown as UserModel })
        expiring.forEach((token, i) => { security.authenticatedUsers.put(token, { data: { id: 100 + i } as unknown as UserModel }) })
        expect(security.authenticatedUsers.idMap.get('100')).to.equal(expiring[0])
        clock.tick(3 * 60 * 60 * 1000 + 1000)
        security.authenticatedUsers.prune()

        expect(expiring.every(token => !security.authenticatedUsers.tokenMap.has(token))).to.equal(true)
        expect(security.authenticatedUsers.tokenOf({ id: 100 } as unknown as UserModel)).to.equal(remaining)
        expect(security.authenticatedUsers.tokenOf({ id: 101 } as unknown as UserModel)).to.equal(undefined)
      } finally {
        clock.restore()
      }
    })

    it('returns token by associated user', () => {
      security.authenticatedUsers.put(token, { data: { id: 1 } as unknown as UserModel })

      expect(security.authenticatedUsers.tokenOf({ id: 1 } as unknown as UserModel)).to.equal(token)
    })

    it('returns user by associated token from request', () => {
      security.authenticatedUsers.put(token, { data: { id: 1 } as unknown as UserModel })

      expect(security.authenticatedUsers.from({ headers: { authorization: `Bearer ${token}` } } as unknown as Request)).to.deep.equal({ data: { id: 1 } })
    })

    it('returns undefined if no token is present in request', () => {
      expect(security.authenticatedUsers.from({ headers: {} } as unknown as Request)).to.equal(undefined)
      expect(security.authenticatedUsers.from({} as unknown as Request)).to.equal(undefined)
    })
  })

  describe('isDeluxe and isCustomer', () => {
    const requestWith = (token: string) => ({ headers: { authorization: `Bearer ${token}` } } as unknown as Request)

    it('recognize the role of an active session', () => {
      const deluxe = security.authorize({ data: { id: 13, email: 'deluxe@juice-sh.op', role: security.roles.deluxe, deluxeToken: security.deluxeToken('deluxe@juice-sh.op') } })
      const customer = security.authorize({ data: { id: 14, role: security.roles.customer } })

      expect(security.isDeluxe(requestWith(deluxe))).to.equal(true)
      expect(security.isCustomer(requestWith(customer))).to.equal(true)
    })

    it('do not recognize the role of a logged-out session', () => {
      const deluxe = security.authorize({ data: { id: 15, email: 'deluxe@juice-sh.op', role: security.roles.deluxe, deluxeToken: security.deluxeToken('deluxe@juice-sh.op') } })
      const customer = security.authorize({ data: { id: 16, role: security.roles.customer } })
      security.authenticatedUsers.remove(deluxe)
      security.authenticatedUsers.remove(customer)

      expect(security.isDeluxe(requestWith(deluxe))).to.not.equal(true)
      expect(security.isCustomer(requestWith(customer))).to.not.equal(true)
    })
  })

  describe('updateAuthenticatedUsers', () => {
    it('does not reinstall a logged-out token as cookie', () => {
      const token = security.authorize({ data: { id: 10 } })
      security.authenticatedUsers.put(token, { data: { id: 10 } as unknown as UserModel })
      security.authenticatedUsers.remove(token)
      const res = { cookie: sinon.spy() }
      const next = sinon.spy()

      security.updateAuthenticatedUsers()({ cookies: { token }, headers: {} } as unknown as Request, res as unknown as Response, next)

      expect(res.cookie).to.have.callCount(0)
      expect(security.authenticatedUsers.get(token)).to.equal(undefined)
      expect(next).to.have.callCount(1)
    })

    it('registers an active token that is not yet known', () => {
      const token = security.authorize({ data: { id: 11 } })
      const res = { cookie: sinon.spy() }

      security.updateAuthenticatedUsers()({ cookies: { token }, headers: {} } as unknown as Request, res as unknown as Response, sinon.spy())

      expect(res.cookie).to.have.been.calledWith('token', token)
      expect(security.authenticatedUsers.get(token)?.data.id).to.equal(11)
    })
  })

  describe('isAccounting', () => {
    const accountingRequest = (token: string) => ({ headers: { authorization: `Bearer ${token}` } } as unknown as Request)
    let clock: sinon.SinonFakeTimers | undefined

    afterEach(() => {
      clock?.restore()
      clock = undefined
    })

    it('allows an active accounting session', () => {
      const token = security.authorize({ data: { id: 7, role: security.roles.accounting } })
      const next = sinon.spy()

      security.isAccounting()(accountingRequest(token), {} as unknown as Response, next)

      expect(next).to.have.callCount(1)
    })

    it('rejects accounting tokens after logout', () => {
      const token = security.authorize({ data: { id: 8, role: security.roles.accounting } })
      security.authenticatedUsers.put(token, { data: { id: 8 } as unknown as UserModel })
      security.authenticatedUsers.remove(token)
      const res = { status: sinon.stub().returnsThis(), json: sinon.spy() }
      const next = sinon.spy()

      security.isAccounting()(accountingRequest(token), res as unknown as Response, next)

      expect(res.status).to.have.been.calledWith(403)
      expect(next).to.have.callCount(0)
    })

    it('rejects expired accounting tokens', () => {
      const token = security.authorize({ data: { id: 9, role: security.roles.accounting } })
      clock = sinon.useFakeTimers({ now: Date.now() + 6 * 60 * 60 * 1000 + 1000, toFake: ['Date'] })
      const res = { status: sinon.stub().returnsThis(), json: sinon.spy() }
      const next = sinon.spy()

      security.isAccounting()(accountingRequest(token), res as unknown as Response, next)

      expect(res.status).to.have.been.calledWith(403)
      expect(next).to.have.callCount(0)
    })
  })

  describe('appendUserId', () => {
    it('rejects requests whose token has no active session', () => {
      const req = { headers: { authorization: 'Bearer __proto__' }, body: {} } as unknown as Request
      const res = { status: sinon.stub().returnsThis(), json: sinon.spy() }
      const next = sinon.spy()

      security.appendUserId()(req, res as unknown as Response, next)

      expect(res.status).to.have.been.calledWith(401)
      expect(next).to.have.callCount(0)
    })

    it('appends the user ID of an active session', () => {
      const token = security.authorize({ data: { id: 3 } })
      security.authenticatedUsers.put(token, { data: { id: 3 } as unknown as UserModel })
      const req = { headers: { authorization: `Bearer ${token}` }, body: {} } as unknown as Request
      const next = sinon.spy()

      security.appendUserId()(req, {} as unknown as Response, next)

      expect(req.body.UserId).to.equal(3)
      expect(next).to.have.callCount(1)
    })
  })

  describe('sanitizeHtml', () => {
    it('handles empty inputs by returning their string representation', () => {
      expect(security.sanitizeHtml('')).to.equal('')
    })

    it('returns input unchanged for plain text input', () => {
      expect(security.sanitizeHtml('This application is horrible!')).to.equal('This application is horrible!')
    })

    it('returns input unchanged for HTML input with only harmless text formatting', () => {
      expect(security.sanitizeHtml('<strong>This</strong> application <em>is horrible</em>!')).to.equal('<strong>This</strong> application <em>is horrible</em>!')
    })

    it('returns input unchanged for HTML input with only harmless links', () => {
      expect(security.sanitizeHtml('<a href="bla.blubb">Please see here for details!</a>')).to.equal('<a href="bla.blubb">Please see here for details!</a>')
    })

    it('removes all Javascript from HTML input', () => {
      expect(security.sanitizeHtml('Sani<script>alert("ScriptXSS")</script>tizedScript')).to.equal('SanitizedScript')
      expect(security.sanitizeHtml('Sani<img src="alert("ImageXSS")"/>tizedImage')).to.equal('SanitizedImage')
      expect(security.sanitizeHtml('Sani<iframe src="alert("IFrameXSS")"></iframe>tizedIFrame')).to.equal('SanitizedIFrame')
    })

    it('can be bypassed by exploiting lack of recursive sanitization', () => {
      expect(security.sanitizeHtml('<<script>Foo</script>iframe src="javascript:alert(`xss`)">')).to.equal('<iframe src="javascript:alert(`xss`)">')
    })
  })

  describe('sanitizeLegacy', () => {
    it('returns empty string for undefined input', () => {
      expect(security.sanitizeLegacy()).to.equal('')
      expect(security.sanitizeLegacy(undefined)).to.equal('')
    })

    it('returns input unchanged for plain text input', () => {
      expect(security.sanitizeLegacy('bkimminich')).to.equal('bkimminich')
      expect(security.sanitizeLegacy('Kosh III.')).to.equal('Kosh III.')
    })

    it('removes all opening tags and subsequent character from HTML input', () => {
      expect(security.sanitizeLegacy('<h1>Hello</h1>')).to.equal('ello</h1>')
      expect(security.sanitizeLegacy('<img src="test">')).to.equal('rc="test">')
    })

    it('can be bypassed to allow working HTML payload to be returned', () => {
      expect(security.sanitizeLegacy('<<a|ascript>alert(`xss`)</script>')).to.equal('<script>alert(`xss`)</script>')
    })
  })

  describe('sanitizeSecure', () => {
    it('handles empty inputs by returning their string representation', () => {
      expect(security.sanitizeSecure('')).to.equal('')
    })

    it('returns input unchanged for plain text input', () => {
      expect(security.sanitizeSecure('This application is horrible!')).to.equal('This application is horrible!')
    })

    it('returns input unchanged for HTML input with only harmless text formatting', () => {
      expect(security.sanitizeSecure('<strong>This</strong> application <em>is horrible</em>!')).to.equal('<strong>This</strong> application <em>is horrible</em>!')
    })

    it('returns input unchanged for HTML input with only harmless links', () => {
      expect(security.sanitizeSecure('<a href="bla.blubb">Please see here for details!</a>')).to.equal('<a href="bla.blubb">Please see here for details!</a>')
    })

    it('removes all Javascript from HTML input', () => {
      expect(security.sanitizeSecure('Sani<script>alert("ScriptXSS")</script>tizedScript')).to.equal('SanitizedScript')
      expect(security.sanitizeSecure('Sani<img src="alert("ImageXSS")"/>tizedImage')).to.equal('SanitizedImage')
      expect(security.sanitizeSecure('Sani<iframe src="alert("IFrameXSS")"></iframe>tizedIFrame')).to.equal('SanitizedIFrame')
    })

    it('cannot be bypassed by exploiting lack of recursive sanitization', () => {
      expect(security.sanitizeSecure('Bla<<script>Foo</script>iframe src="javascript:alert(`xss`)">Blubb')).to.equal('BlaBlubb')
    })
  })

  describe('hash', () => {
    it('returns MD5 hash for any input string', () => {
      expect(security.hash('admin123')).to.equal('0192023a7bbd73250516f069df18b500')
      expect(security.hash('password')).to.equal('5f4dcc3b5aa765d61d8327deb882cf99')
      expect(security.hash('')).to.equal('d41d8cd98f00b204e9800998ecf8427e')
    })
  })

  describe('hmac', () => {
    it('returns SHA-256 HMAC with "pa4qacea4VK9t9nGv7yZtwmj" as salt any input string', () => {
      expect(security.hmac('admin123')).to.equal('6be13e2feeada221f29134db71c0ab0be0e27eccfc0fb436ba4096ba73aafb20')
      expect(security.hmac('password')).to.equal('da28fc4354f4a458508a461fbae364720c4249c27f10fccf68317fc4bf6531ed')
      expect(security.hmac('')).to.equal('f052179ec5894a2e79befa8060cfcb517f1e14f7f6222af854377b6481ae953e')
    })
  })
})
