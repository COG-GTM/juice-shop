/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { ordersCollection } from '../../data/mongodb'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/track-order/:id', () => {
  void it('GET tracking results for the order id', async () => {
    const order = await ordersCollection.findOne({})
    assert.ok(order)
    const res = await request(app)
      .get(`/rest/track-order/${order.orderId}`)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data[0].orderId, order.orderId)
    assert.equal(res.body.data[0].email, order.email)
    assert.equal(res.body.data[0].totalPrice, order.totalPrice)
  })

  void it('GET order lookup does not return all orders when injecting into orderId', async () => {
    const res = await request(app)
      .get('/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.deepEqual(res.body.data, [{ orderId: 'true' }])
  })
})
