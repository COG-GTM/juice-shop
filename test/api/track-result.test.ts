/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as db from '../../data/mongodb'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/track-order/:id', () => {
  void it('GET tracking results for the order id', async () => {
    const [order]: any[] = await db.ordersCollection.find({})
    const res = await request(app)
      .get(`/rest/track-order/${order.orderId}`)
    assert.equal(res.status, 200)
    assert.equal(res.body.data.length, 1)
    assert.equal(res.body.data[0].orderId, order.orderId)
    assert.equal(res.body.data[0].totalPrice, order.totalPrice)
    assert.ok(Array.isArray(res.body.data[0].products))
  })

  void it('GET does not return all orders when injecting into orderId', async () => {
    const res = await request(app)
      .get('/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27')
    assert.equal(res.status, 200)
    assert.ok(Array.isArray(res.body.data))
    assert.equal(res.body.data.length, 1)
    assert.deepEqual(res.body.data[0], { orderId: 'true' })
  })

  void it('GET strips HTML from the echoed orderId', async () => {
    const res = await request(app)
      .get('/rest/track-order/' + encodeURIComponent('<iframe src="javascript:alert(`xss`)">'))
    assert.equal(res.status, 200)
    assert.equal(res.body.data.length, 1)
    assert.match(res.body.data[0].orderId, /^[\w-]*$/)
  })
})
