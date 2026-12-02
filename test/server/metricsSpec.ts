/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { requireScrapeToken } from '../../routes/metrics'
const expect = chai.expect
chai.use(sinonChai)

describe('metrics', () => {
  describe('requireScrapeToken', () => {
    let req: any
    let res: any
    let next: any
    let originalToken: string | undefined

    beforeEach(() => {
      originalToken = process.env.METRICS_SCRAPE_TOKEN
      req = { headers: {} }
      res = { status: sinon.stub(), set: sinon.stub(), end: sinon.spy() }
      res.status.returns(res)
      res.set.returns(res)
      next = sinon.spy()
    })

    afterEach(() => {
      if (originalToken === undefined) {
        delete process.env.METRICS_SCRAPE_TOKEN
      } else {
        process.env.METRICS_SCRAPE_TOKEN = originalToken
      }
    })

    it('should respond 404 when no scrape token is configured', () => {
      delete process.env.METRICS_SCRAPE_TOKEN

      requireScrapeToken()(req, res, next)

      expect(res.status).to.have.been.calledWith(404)
      expect(next).to.have.callCount(0)
    })

    it('should respond 401 when the request has no token', () => {
      process.env.METRICS_SCRAPE_TOKEN = 'expected-token'

      requireScrapeToken()(req, res, next)

      expect(res.status).to.have.been.calledWith(401)
      expect(next).to.have.callCount(0)
    })

    it('should respond 401 when the request has a wrong token', () => {
      process.env.METRICS_SCRAPE_TOKEN = 'expected-token'
      req.headers.authorization = 'Bearer wrong-token'

      requireScrapeToken()(req, res, next)

      expect(res.status).to.have.been.calledWith(401)
      expect(next).to.have.callCount(0)
    })

    it('should pass through when the request has the correct token', () => {
      process.env.METRICS_SCRAPE_TOKEN = 'expected-token'
      req.headers.authorization = 'Bearer expected-token'

      requireScrapeToken()(req, res, next)

      expect(next).to.have.callCount(1)
      expect(res.status).to.have.callCount(0)
    })

    it('should accept the auth scheme case-insensitively with extra whitespace', () => {
      process.env.METRICS_SCRAPE_TOKEN = 'expected-token'
      req.headers.authorization = 'bearer   expected-token'

      requireScrapeToken()(req, res, next)

      expect(next).to.have.callCount(1)
      expect(res.status).to.have.callCount(0)
    })
  })
})
