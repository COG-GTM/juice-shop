/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import express, { type Request, type Response } from 'express'
import request from 'supertest'
import chai from 'chai'

import { authRateLimitDefaults, createRateLimiter } from '../../lib/rateLimit'

const expect = chai.expect

function appWith (limiter: express.RequestHandler, status = 200) {
  const app = express()
  app.get('/', limiter, (req: Request, res: Response) => { res.sendStatus(status) })
  return app
}

describe('rateLimit', () => {
  describe('authRateLimitDefaults', () => {
    it('allows 100 requests per 5 minutes', () => {
      expect(authRateLimitDefaults.windowMs).to.equal(5 * 60 * 1000)
      expect(authRateLimitDefaults.limit).to.equal(100)
    })

    it('cannot be modified at runtime', () => {
      expect(Object.isFrozen(authRateLimitDefaults)).to.equal(true)
    })
  })

  describe('createRateLimiter', () => {
    it('applies the default limit when no options are given', async () => {
      const res = await request(appWith(createRateLimiter())).get('/')

      expect(res.status).to.equal(200)
      expect(res.headers['x-ratelimit-limit']).to.equal('100')
      expect(res.headers['x-ratelimit-remaining']).to.equal('99')
    })

    it('rejects requests over the limit with 429', async () => {
      const app = appWith(createRateLimiter({ limit: 2 }))

      await request(app).get('/').expect(200)
      await request(app).get('/').expect(200)
      await request(app).get('/').expect(429)
    })

    it('tracks clients separately by key', async () => {
      const app = appWith(createRateLimiter({ limit: 1, keyGenerator: (req: Request) => req.get('X-Client') ?? '' }))

      await request(app).get('/').set('X-Client', 'a').expect(200)
      await request(app).get('/').set('X-Client', 'a').expect(429)
      await request(app).get('/').set('X-Client', 'b').expect(200)
    })

    it('only counts failed requests when skipSuccessfulRequests is set', async () => {
      const okApp = appWith(createRateLimiter({ limit: 1, skipSuccessfulRequests: true }))
      await request(okApp).get('/').expect(200)
      await request(okApp).get('/').expect(200)

      const failingApp = appWith(createRateLimiter({ limit: 1, skipSuccessfulRequests: true }), 401)
      await request(failingApp).get('/').expect(401)
      await request(failingApp).get('/').expect(429)
    })

    it('returns a fresh limiter with its own counter for every call', async () => {
      const first = appWith(createRateLimiter({ limit: 1 }))
      const second = appWith(createRateLimiter({ limit: 1 }))

      await request(first).get('/').expect(200)
      await request(first).get('/').expect(429)
      await request(second).get('/').expect(200)
    })
  })
})
