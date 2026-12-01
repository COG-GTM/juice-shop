/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// @ts-expect-error FIXME no typescript definitions for z85 :(
import z85 from 'z85'
import chai from 'chai'
import crypto from 'node:crypto'
import * as security from '../../lib/insecurity'
import type { UserModel } from 'models/user'
import type { Request } from 'express'
const expect = chai.expect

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
    it('returns user by associated token', () => {
      security.authenticatedUsers.put('11111', { data: { id: 1 } as unknown as UserModel })

      expect(security.authenticatedUsers.get('11111')).to.deep.equal({ data: { id: 1 } })
    })

    it('returns undefined if no token is passed in', () => {
      expect(security.authenticatedUsers.get(undefined)).to.equal(undefined)
    })

    it('returns token by associated user', () => {
      security.authenticatedUsers.put('11111', { data: { id: 1 } as unknown as UserModel })

      expect(security.authenticatedUsers.tokenOf({ id: 1 } as unknown as UserModel)).to.equal('11111')
    })

    it('returns user by associated token from request', () => {
      security.authenticatedUsers.put('11111', { data: { id: 1 } as unknown as UserModel })

      expect(security.authenticatedUsers.from({ headers: { authorization: 'Bearer 11111' } } as unknown as Request)).to.deep.equal({ data: { id: 1 } })
    })

    it('returns undefined if no token is present in request', () => {
      expect(security.authenticatedUsers.from({ headers: {} } as unknown as Request)).to.equal(undefined)
      expect(security.authenticatedUsers.from({} as unknown as Request)).to.equal(undefined)
    })
  })

  describe('isAdmin', () => {
    const run = (headers: Record<string, string>) => {
      let nextCalled = false
      let statusCode: number | undefined
      const res = { status: (code: number) => { statusCode = code; return { json: () => {} } } }
      security.isAdmin()({ headers } as unknown as Request, res as any, () => { nextCalled = true })
      return { nextCalled, statusCode }
    }

    it('lets a validly signed admin token pass', () => {
      const token = security.authorize({ data: { email: 'admin@juice-sh.op', role: 'admin' } })
      expect(run({ authorization: `Bearer ${token}` })).to.deep.equal({ nextCalled: true, statusCode: undefined })
    })

    it('rejects customer, deluxe and accounting tokens with 403', () => {
      for (const role of ['customer', 'deluxe', 'accounting']) {
        const token = security.authorize({ data: { email: 'jim@juice-sh.op', role } })
        expect(run({ authorization: `Bearer ${token}` })).to.deep.equal({ nextCalled: false, statusCode: 403 })
      }
    })

    it('rejects missing and unsigned tokens with 403', () => {
      expect(run({})).to.deep.equal({ nextCalled: false, statusCode: 403 })
      const unsigned = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url') + '.' +
        Buffer.from(JSON.stringify({ data: { email: 'admin@juice-sh.op', role: 'admin' } })).toString('base64url') + '.'
      expect(run({ authorization: `Bearer ${unsigned}` })).to.deep.equal({ nextCalled: false, statusCode: 403 })
    })

    it('rejects expired admin tokens with 403', () => {
      const token = security.authorize({ data: { email: 'admin@juice-sh.op', role: 'admin' }, exp: Math.floor(Date.now() / 1000) - 60 })
      expect(run({ authorization: `Bearer ${token}` })).to.deep.equal({ nextCalled: false, statusCode: 403 })
    })

    it('rejects HS256 tokens signed with the public key and malformed tokens with 403', () => {
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
      const payload = Buffer.from(JSON.stringify({ data: { email: 'admin@juice-sh.op', role: 'admin' } })).toString('base64url')
      const signature = crypto.createHmac('sha256', security.publicKey).update(`${header}.${payload}`).digest('base64url')
      expect(run({ authorization: `Bearer ${header}.${payload}.${signature}` })).to.deep.equal({ nextCalled: false, statusCode: 403 })
      expect(run({ authorization: 'Bearer not.a.jwt' })).to.deep.equal({ nextCalled: false, statusCode: 403 })
    })
  })

  describe('isAdminOrSelf', () => {
    const run = (headers: Record<string, string>, id: string) => {
      let nextCalled = false
      let statusCode: number | undefined
      const res = { status: (code: number) => { statusCode = code; return { json: () => {} } } }
      security.isAdminOrSelf()({ headers, params: { id } } as unknown as Request, res as any, () => { nextCalled = true })
      return { nextCalled, statusCode }
    }

    it('lets admins read any user', () => {
      const token = security.authorize({ data: { id: 1, email: 'admin@juice-sh.op', role: 'admin' } })
      expect(run({ authorization: `Bearer ${token}` }, '2')).to.deep.equal({ nextCalled: true, statusCode: undefined })
    })

    it('lets customers read only their own user', () => {
      const token = security.authorize({ data: { id: 2, email: 'jim@juice-sh.op', role: 'customer' } })
      expect(run({ authorization: `Bearer ${token}` }, '2')).to.deep.equal({ nextCalled: true, statusCode: undefined })
      expect(run({ authorization: `Bearer ${token}` }, '1')).to.deep.equal({ nextCalled: false, statusCode: 403 })
    })

    it('rejects unsigned tokens claiming the requested id with 403', () => {
      const unsigned = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url') + '.' +
        Buffer.from(JSON.stringify({ data: { id: 1, email: 'admin@juice-sh.op', role: 'customer' } })).toString('base64url') + '.'
      expect(run({ authorization: `Bearer ${unsigned}` }, '1')).to.deep.equal({ nextCalled: false, statusCode: 403 })
    })
  })

  describe('verifiedAuthenticatedUser', () => {
    it('returns the cached session for an RS256-signed token', () => {
      const token = security.authorize({ data: { id: 4 } })
      security.authenticatedUsers.put(token, { data: { id: 4 } as unknown as UserModel })

      expect(security.verifiedAuthenticatedUser({ headers: { authorization: 'Bearer ' + token } } as unknown as Request)?.data.id).to.equal(4)
    })

    it('ignores a cached session whose token has a forged signature', () => {
      const [header, payload] = security.authorize({ data: { id: 4 } }).split('.')
      const token = `${header}.${payload}.c2ln`
      security.authenticatedUsers.put(token, { data: { id: 4 } as unknown as UserModel })

      expect(security.verifiedAuthenticatedUser({ headers: { authorization: 'Bearer ' + token } } as unknown as Request)).to.equal(undefined)
    })
  })

  describe('rehydrateAuthenticatedUserFromHeader', () => {
    const rehydrate = (token: string, requestCookies: Record<string, string> = {}) => {
      const cookies: Record<string, string> = {}
      security.rehydrateAuthenticatedUserFromHeader()({ headers: { authorization: 'Bearer ' + token }, cookies: requestCookies } as unknown as Request, { cookie: (name: string, value: string) => { cookies[name] = value } } as any, () => {})
      return cookies
    }

    it('keeps an existing session cookie of another account', () => {
      const token = security.authorize({ data: { id: 44 } })

      expect(rehydrate(token, { token: 'other-session' }).token).to.equal(undefined)
    })

    it('restores the session cookie for the rehydrated token', () => {
      const token = security.authorize({ data: { id: 43 } })

      expect(rehydrate(token).token).to.equal(token)
    })

    it('indexes the restored token when the user has no active session', () => {
      const token = security.authorize({ data: { id: 41 } })
      rehydrate(token)

      expect(security.authenticatedUsers.tokenOf({ id: 41 } as unknown as UserModel)).to.equal(token)
    })

    it('keeps the newer session indexed when an older token is restored', () => {
      const newer = security.authorize({ data: { id: 42 }, iat: 2 })
      security.authenticatedUsers.put(newer, { data: { id: 42 } as unknown as UserModel })
      const older = security.authorize({ data: { id: 42 }, iat: 1 })
      rehydrate(older)

      expect(security.authenticatedUsers.get(older)?.data.id).to.equal(42)
      expect(security.authenticatedUsers.tokenOf({ id: 42 } as unknown as UserModel)).to.equal(newer)
    })
  })

  describe('bindUserId', () => {
    const bind = (req: any) => {
      let nextCalled = false
      security.bindUserId()(req as Request, {} as any, () => { nextCalled = true })
      expect(nextCalled).to.equal(true)
      return req.body
    }
    const tokenExpiringIn = (seconds: number) => [{ alg: 'RS256', typ: 'JWT' }, { data: {}, exp: Math.floor(Date.now() / 1000) + seconds }]
      .map(part => Buffer.from(JSON.stringify(part)).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'))
      .join('.') + '.c2ln'

    it('replaces a client-supplied UserId with the id of the authenticated user', () => {
      const token = security.authorize({ data: { id: 2 } })
      security.authenticatedUsers.put(token, { data: { id: 2 } as unknown as UserModel })

      expect(bind({ headers: { authorization: 'Bearer ' + token }, body: { UserId: 1, comment: 'x' } })).to.deep.equal({ UserId: 2, comment: 'x' })
    })

    it('sets UserId to null for a token sent only as cookie', () => {
      const token = tokenExpiringIn(3600)
      security.authenticatedUsers.put(token, { data: { id: 3 } as unknown as UserModel })

      expect(bind({ headers: {}, cookies: { token }, body: { UserId: 3 } }).UserId).to.equal(null)
    })

    it('ignores a cached session whose token is not RS256-signed', () => {
      const token = tokenExpiringIn(3600)
      security.authenticatedUsers.put(token, { data: { id: 2 } as unknown as UserModel })

      expect(bind({ headers: { authorization: 'Bearer ' + token }, body: { UserId: 2 } }).UserId).to.equal(null)
    })

    it('sets UserId to null for an expired token', () => {
      const token = security.authorize({ data: { id: 2 }, exp: Math.floor(Date.now() / 1000) - 60 })
      security.authenticatedUsers.put(token, { data: { id: 2 } as unknown as UserModel })

      expect(bind({ headers: { authorization: 'Bearer ' + token }, cookies: { token }, body: { UserId: 2 } }).UserId).to.equal(null)
    })

    it('uses the id from a validly signed token when no session is cached', () => {
      const token = security.authorize({ data: { id: 7 } })

      expect(bind({ headers: { authorization: 'Bearer ' + token }, body: { UserId: 1 } }).UserId).to.equal(7)
    })

    it('sets UserId to null for an uncached token with an invalid signature', () => {
      const [header, payload] = security.authorize({ data: { id: 7 } }).split('.')

      expect(bind({ headers: { authorization: `Bearer ${header}.${payload}.c2ln` }, body: { UserId: 7 } }).UserId).to.equal(null)
    })

    it('sets UserId to null for anonymous requests', () => {
      expect(bind({ headers: {}, body: { UserId: 1 } }).UserId).to.equal(null)
    })

    it('sets UserId to null for an unknown token', () => {
      expect(bind({ headers: { authorization: 'Bearer unknown' }, cookies: { token: 'unknown' }, body: { UserId: 1 } }).UserId).to.equal(null)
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
