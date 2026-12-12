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
  void it('GET tracking results for the order id', async () => {
    const res = await request(app)
      .get('/rest/track-order/5267-f9cd5882f54c75a3')
    assert.equal(res.status, 200)
  })

  void it('GET tracking results only returns the order with the exact order id', async () => {
    const [order] = await ordersCollection.find({})
    const res = await request(app)
      .get(`/rest/track-order/${order.orderId}`)
    assert.equal(res.status, 200)
    assert.equal(res.body.data.length, 1)
    assert.equal(res.body.data[0].orderId, order.orderId)
    assert.equal(res.body.data[0].email, order.email)
    assert.deepEqual(res.body.data[0].products, JSON.parse(JSON.stringify(order.products)))
    assert.ok(res.body.data[0].products.length > 0)
    assert.equal(res.body.data[0].totalPrice, order.totalPrice)
    assert.equal(res.body.data[0].eta, order.eta)
    assert.ok(res.body.data[0].eta)
  })

  void it('GET does not return all orders when injecting into orderId', async () => {
    const res = await request(app)
      .get(`/rest/track-order/${encodeURIComponent("' || true || '")}`)
    assert.equal(res.status, 200)
    assert.equal(res.body.data.length, 1)
    assert.equal(res.body.data[0].email, undefined)
  })

  void it('GET does not evaluate injected JavaScript in orderId', async () => {
    const t0 = Date.now()
    const res = await request(app)
      .get(`/rest/track-order/${encodeURIComponent("'; sleep(1000); '")}`)
    assert.equal(res.status, 200)
    assert.ok(Date.now() - t0 < 1000)
    assert.equal(res.body.data.length, 1)
    assert.equal(res.body.data[0].email, undefined)
  })
})
