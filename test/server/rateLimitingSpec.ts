/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import type { Request } from 'express'
import * as security from '../../lib/insecurity'
import { accountByEmail, accountBySecondFactorToken, ipKey } from '../../lib/rateLimiting'
const expect = chai.expect

describe('rateLimiting', () => {
  describe('ipKey', () => {
    it('keeps IPv4 and IPv4-mapped addresses as they are', () => {
      expect(ipKey('10.0.0.1')).to.equal('10.0.0.1')
      expect(ipKey('::ffff:127.0.0.1')).to.equal('::ffff:127.0.0.1')
      expect(ipKey('::ffff:a00:1')).to.equal('::ffff:a00:1')
      expect(ipKey('0:0:0:0:0:ffff:a00:1')).to.equal('0:0:0:0:0:ffff:a00:1')
      expect(ipKey('0:0:0:0:0:ffff:10.0.0.2')).to.equal('0:0:0:0:0:ffff:10.0.0.2')
    })

    it('groups IPv6 addresses by their /64 prefix', () => {
      expect(ipKey('2001:db8:1:2:aaaa::1')).to.equal('2001:db8:1:2::/64')
      expect(ipKey('2001:0db8:0001:0002:bbbb:cccc:dddd:eeee')).to.equal('2001:db8:1:2::/64')
      expect(ipKey('2001:db8::5')).to.equal('2001:db8:0:0::/64')
      expect(ipKey('::1')).to.equal('0:0:0:0::/64')
      expect(ipKey('fe80::1%eth0')).to.equal('fe80:0:0:0::/64')
    })
  })

  describe('accountByEmail', () => {
    it('keys on the exact email address as the user lookups are case-sensitive', () => {
      expect(accountByEmail({ body: { email: 'Morty@juice-sh.op' } } as unknown as Request)).to.equal('email:Morty@juice-sh.op')
    })

    it('puts all non-string emails into one shared bucket', () => {
      expect(accountByEmail({ body: { email: ['a@b.c'] } } as unknown as Request)).to.equal('email:non-string')
      expect(accountByEmail({ body: { email: { a: 1 } } } as unknown as Request)).to.equal('email:non-string')
    })

    it('returns undefined without an email', () => {
      expect(accountByEmail({ body: {} } as unknown as Request)).to.equal(undefined)
      expect(accountByEmail({ body: 'text' } as unknown as Request)).to.equal(undefined)
    })
  })

  describe('accountBySecondFactorToken', () => {
    it('returns the user id from a validly signed temporary token', () => {
      const tmpToken = security.authorize({ userId: 10, type: 'password_valid_needs_second_factor_token' })
      expect(accountBySecondFactorToken({ body: { tmpToken } } as unknown as Request)).to.equal('user:10')
    })

    it('returns the user id from an unsigned temporary token as /rest/2fa/verify accepts it', () => {
      const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
      const payload = Buffer.from(JSON.stringify({ userId: 10, type: 'password_valid_needs_second_factor_token' })).toString('base64url')
      expect(accountBySecondFactorToken({ body: { tmpToken: `${header}.${payload}.` } } as unknown as Request)).to.equal('user:10')
    })

    it('puts numeric string user ids into the same bucket as the number', () => {
      const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
      for (const userId of ['10', '010', ' 10 ', '10.0']) {
        const payload = Buffer.from(JSON.stringify({ userId, type: 'password_valid_needs_second_factor_token' })).toString('base64url')
        expect(accountBySecondFactorToken({ body: { tmpToken: `${header}.${payload}.` } } as unknown as Request)).to.equal('user:10')
      }
    })

    it('returns undefined for a user id that is neither a number nor a string', () => {
      const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
      const payload = Buffer.from(JSON.stringify({ userId: { toString: 1, valueOf: 1 } })).toString('base64url')
      expect(accountBySecondFactorToken({ body: { tmpToken: `${header}.${payload}.` } } as unknown as Request)).to.equal(undefined)
    })

    it('returns undefined for a token with a malformed JSON payload', () => {
      const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
      const payload = Buffer.from('{bad').toString('base64url')
      expect(accountBySecondFactorToken({ body: { tmpToken: `${header}.${payload}.` } } as unknown as Request)).to.equal(undefined)
    })

    it('returns undefined for a missing or non-string token', () => {
      expect(accountBySecondFactorToken({ body: {} } as unknown as Request)).to.equal(undefined)
      expect(accountBySecondFactorToken({ body: { tmpToken: 42 } } as unknown as Request)).to.equal(undefined)
    })
  })
})
