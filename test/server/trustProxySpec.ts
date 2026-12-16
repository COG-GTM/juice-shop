/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import express, { type Request, type Response } from 'express'
import { rateLimit } from 'express-rate-limit'
import request from 'supertest'
import config from 'config'
import chai from 'chai'

describe('trust proxy', () => {
  it('does not trust X-Forwarded-For from clients by default', () => {
    chai.expect(config.get<number>('server.trustProxy')).to.equal(0)
  })

  it('keeps rate limits from being bypassed by varying X-Forwarded-For', async () => {
    const app = express()
    app.set('trust proxy', config.get<number>('server.trustProxy'))
    app.get('/', rateLimit({ windowMs: 5 * 60 * 1000, max: 2, validate: false }), (req: Request, res: Response) => { res.sendStatus(200) })

    await request(app).get('/').set('X-Forwarded-For', '10.0.0.1').expect(200)
    await request(app).get('/').set('X-Forwarded-For', '10.0.0.2').expect(200)
    await request(app).get('/').set('X-Forwarded-For', '10.0.0.3').expect(429)
  })
})
