/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import crypto from 'node:crypto'
import chai from 'chai'
import sinon from 'sinon'
import sinonChai from 'sinon-chai'
import * as security from '../../lib/insecurity'
const expect = chai.expect
chai.use(sinonChai)

const base64url = (input: string | Buffer) => Buffer.from(input).toString('base64url')
const payload = base64url(JSON.stringify({ data: { email: 'admin@juice-sh.op', role: 'admin' }, iat: Math.floor(Date.now() / 1000) }))
const unsignedToken = `${base64url(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${payload}.`
const publicKeyHmacToken = () => {
  const signingInput = `${base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${payload}`
  return `${signingInput}.${crypto.createHmac('sha256', security.publicKey).update(signingInput).digest('base64url')}`
}

describe('JWT and key hardening', () => {
  describe('verify', () => {
    it('rejects an unsigned token with alg "none"', () => {
      expect(security.verify(unsignedToken)).to.equal(false)
    })

    it('rejects an HS256 token signed with the public RSA key', () => {
      expect(security.verify(publicKeyHmacToken())).to.equal(false)
    })

    it('accepts an RS256 token issued by authorize()', () => {
      expect(security.verify(security.authorize({ data: { email: 'admin@juice-sh.op' } }))).to.equal(true)
    })
  })

  describe('isAuthorized', () => {
    const callWith = async (token: string) => {
      const next = sinon.spy()
      await new Promise<void>((resolve) => {
        void security.isAuthorized()({ headers: { authorization: `Bearer ${token}` } } as any, {} as any, (...args: unknown[]) => { next(...args); resolve() })
      })
      return next
    }

    it('rejects an unsigned token with alg "none"', async () => {
      expect(await callWith(unsignedToken)).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })

    it('rejects an HS256 token signed with the public RSA key', async () => {
      expect(await callWith(publicKeyHmacToken())).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })

    it('accepts an RS256 token issued by authorize()', async () => {
      expect(await callWith(security.authorize({ data: { email: 'admin@juice-sh.op' } }))).to.have.been.calledWithExactly()
    })
  })

  describe('updateAuthenticatedUsers', () => {
    const callWith = (token: string) => {
      const res = { cookie: sinon.spy() }
      security.updateAuthenticatedUsers()({ cookies: { token }, headers: {} } as any, res as any, sinon.spy())
      return res
    }

    it('does not register an unsigned token with alg "none"', () => {
      expect(callWith(unsignedToken).cookie).to.have.callCount(0)
      expect(security.authenticatedUsers.get(unsignedToken)).to.equal(undefined)
    })

    it('does not register an HS256 token signed with the public RSA key', () => {
      const token = publicKeyHmacToken()
      expect(callWith(token).cookie).to.have.callCount(0)
      expect(security.authenticatedUsers.get(token)).to.equal(undefined)
    })

    it('registers an RS256 token issued by authorize()', () => {
      const token = security.authorize({ data: { email: 'admin@juice-sh.op' } })
      expect(callWith(token).cookie).to.have.been.calledWith('token', token)
      expect(security.authenticatedUsers.get(token)).to.not.equal(undefined)
    })
  })

  describe('signing keys and secrets', () => {
    it('does not embed a private key in the source code', () => {
      expect(fs.readFileSync('lib/insecurity.ts', 'utf8')).to.not.match(/-----BEGIN [A-Z ]*PRIVATE KEY-----/)
    })

    it('does not use the formerly committed RSA key pair', () => {
      const fingerprint = crypto.createHash('sha256').update(crypto.createPublicKey(security.publicKey).export({ type: 'spki', format: 'der' })).digest('hex')
      expect(fingerprint).to.not.equal('b03e0bd15881d52c061a4d27025dabc5f983ad6676a882915fc60a03545ee1ac')
    })

    it('does not use the formerly hardcoded HMAC key', () => {
      expect(security.hmac('admin123')).to.not.equal('6be13e2feeada221f29134db71c0ab0be0e27eccfc0fb436ba4096ba73aafb20')
    })

    it('does not derive deluxe tokens from the formerly committed private key', () => {
      expect(security.deluxeToken('bjoern@owasp.org')).to.not.equal('efe2f1599e2d93440d5243a1ffaf5a413b70cf3ac97156bd6fab9b5ddfcbe0e4')
    })

    it('uses a deluxe token secret that is separate from the HMAC key', () => {
      expect(security.deluxeToken('bjoern@owasp.org')).to.not.equal(security.hmac('bjoern@owasp.org' + security.roles.deluxe))
    })
  })
})
