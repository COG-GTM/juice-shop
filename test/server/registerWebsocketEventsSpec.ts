/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { isAuthenticated, socketUserFrom } from '../../lib/startup/registerWebsocketEvents'
import * as security from '../../lib/insecurity'

const expect = chai.expect

describe('registerWebsocketEvents', () => {
  describe('isAuthenticated', () => {
    it('rejects a missing user', () => {
      expect(isAuthenticated(undefined)).to.equal(false)
    })

    it('accepts a user whose token has not expired yet', () => {
      expect(isAuthenticated({ exp: Math.floor(Date.now() / 1000) + 60 })).to.equal(true)
    })

    it('rejects a user whose token expired after the socket connected', () => {
      expect(isAuthenticated({ exp: Math.floor(Date.now() / 1000) - 1 })).to.equal(false)
    })
  })

  describe('socketUserFrom', () => {
    it('returns undefined for a token with an unparsable payload', () => {
      const b64 = (value: string) => Buffer.from(value).toString('base64url')
      expect(socketUserFrom({ auth: { token: `${b64('{"alg":"RS256","typ":"JWT"}')}.${b64('{bad')}.x` } })).to.equal(undefined)
    })

    it('returns the user id for a valid token', () => {
      const token = security.authorize({ data: { id: 1 } })
      expect(socketUserFrom({ auth: { token } })?.id).to.equal(1)
    })
  })
})
