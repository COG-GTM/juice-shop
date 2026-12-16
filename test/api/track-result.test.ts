/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { ordersCollection } from '../../data/mongodb'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/track-order/:id', () => {
  void it('GET tracking results for an existing order id', async () => {
    const [order] = await ordersCollection.find({})
    const res = await request(app)
      .get(`/rest/track-order/${order.orderId}`)
    assert.equal(res.status, 200)
    assert.equal(res.body.data.length, 1)
    const item = res.body.data[0]
    assert.equal(item.orderId, order.orderId)
    assert.equal(typeof item.email, 'string')
    assert.equal(typeof item.totalPrice, 'number')
    assert.ok(Array.isArray(item.products))
    assert.equal(typeof item.eta, 'string')
  })

  void it('GET only the fallback item for an unknown order id', async () => {
    const res = await request(app)
      .get('/rest/track-order/5267-f9cd5882f54c75a3')
    assert.equal(res.status, 200)
    assert.deepEqual(res.body.data, [{ orderId: '5267-f9cd5882f54c75a3' }])
  })

  void it('GET is rejected when injecting into orderId', async () => {
    const res = await request(app)
      .get('/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27')
    assert.equal(res.status, 400)
    assert.equal(res.body.data, undefined)
  })

  void it('GET is rejected for markup in orderId', async () => {
    const res = await request(app)
      .get('/rest/track-order/' + encodeURIComponent('<iframe src="javascript:alert(`xss`)">'))
    assert.equal(res.status, 400)
    assert.equal(res.body.data, undefined)
  })
})
