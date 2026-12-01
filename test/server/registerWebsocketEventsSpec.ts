/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { socketUserFrom } from '../../lib/startup/registerWebsocketEvents'
import * as security from '../../lib/insecurity'

const expect = chai.expect

describe('registerWebsocketEvents', () => {
  describe('socketUserFrom', () => {
    it('returns undefined for a token with an unparsable payload', () => {
      const b64 = (value: string) => Buffer.from(value).toString('base64url')
      expect(socketUserFrom(`${b64('{"alg":"RS256","typ":"JWT"}')}.${b64('{bad')}.x`)).to.equal(undefined)
    })

    it('returns undefined for an expired token', () => {
      expect(socketUserFrom(security.authorize({ data: { id: 1 }, exp: Math.floor(Date.now() / 1000) - 1 }))).to.equal(undefined)
    })

    it('returns the user id for a valid token', () => {
      const token = security.authorize({ data: { id: 1 } })
      expect(socketUserFrom(token)?.id).to.equal(1)
    })
  })
})
