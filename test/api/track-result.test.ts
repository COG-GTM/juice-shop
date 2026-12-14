/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { loadStaticUserData } from '../../data/staticData'

let app: Express
let adminHeaders: Record<string, string>
let jimHeaders: Record<string, string>
let adminOrderId: string

const domain = config.get<string>('application.domain')

before(async () => {
  const result = await createTestApp()
  app = result.app
  const users = await loadStaticUserData()
  const headersOf = async (key: string) => {
    const user = users.find(user => user.key === key)
    if (user === undefined) throw new Error(`Unknown static user ${key}`)
    return { Authorization: `Bearer ${(await login(app, { email: `${user.email}@${domain}`, password: user.password })).token}` }
  }
  adminHeaders = await headersOf('admin')
  jimHeaders = await headersOf('jim')
  const history = await request(app).get('/rest/order-history').set(adminHeaders)
  adminOrderId = history.body.data[0].orderId
}, { timeout: 60000 })

void describe('/rest/track-order/:id', () => {
  void it('GET tracking results for an unknown order id', async () => {
    const res = await request(app)
      .get('/rest/track-order/5267-f9cd5882f54c75a3')
      .set(adminHeaders)
    assert.equal(res.status, 200)
    assert.deepEqual(res.body.data, [{ orderId: '5267-f9cd5882f54c75a3' }])
  })

  void it('GET tracking results for an own order', async () => {
    const res = await request(app)
      .get(`/rest/track-order/${adminOrderId}`)
      .set(adminHeaders)
    assert.equal(res.status, 200)
    assert.equal(res.body.data.length, 1)
    const order = res.body.data[0]
    assert.equal(order.orderId, adminOrderId)
    assert.equal(typeof order.totalPrice, 'number')
    assert.ok(Array.isArray(order.products))
    assert.equal(typeof order.eta, 'string')
  })

  void it('GET tracking results requires an authenticated user', async () => {
    const res = await request(app)
      .get(`/rest/track-order/${adminOrderId}`)
    assert.equal(res.status, 401)
  })

  void it('GET tracking results of another user\'s order reveals no order details', async () => {
    const res = await request(app)
      .get(`/rest/track-order/${adminOrderId}`)
      .set(jimHeaders)
    assert.equal(res.status, 200)
    assert.deepEqual(res.body.data, [{ orderId: adminOrderId }])
  })

  void it('GET all orders by injecting into orderId is not possible', async () => {
    const res = await request(app)
      .get('/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27')
      .set(adminHeaders)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.length, 1)
    assert.equal(res.body.data[0].totalPrice, undefined)
    assert.equal(res.body.data[0].email, undefined)
  })

  void it('GET tracking results never reflect markup from the order id', async () => {
    const res = await request(app)
      .get(`/rest/track-order/${encodeURIComponent('<iframe src="javascript:alert(`xss`)">')}`)
      .set(adminHeaders)
    assert.equal(res.status, 200)
    assert.ok(!/[<>"]/.test(res.body.data[0].orderId))
  })
})
