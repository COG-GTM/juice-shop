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

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/order-history', () => {
  void it('GET own previous orders', async () => {
    const { token } = await login(app, {
      email: 'admin@' + config.get<string>('application.domain'),
      password: 'admin123'
    })

    const res = await request(app)
      .get('/rest/order-history')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })

    assert.equal(res.status, 200)
    assert.equal(res.body.data[0].totalPrice, 8.96)
    assert.equal(res.body.data[0].delivered, false)
    assert.equal(res.body.data[0].products[0].quantity, 3)
    assert.equal(res.body.data[0].products[0].name, 'Apple Juice (1000ml)')
    assert.equal(res.body.data[0].products[0].price, 1.99)
    assert.equal(res.body.data[0].products[0].total, 5.97)
    assert.equal(res.body.data[0].products[1].quantity, 1)
    assert.equal(res.body.data[0].products[1].name, 'Orange Juice (1000ml)')
    assert.equal(res.body.data[0].products[1].price, 2.99)
    assert.equal(res.body.data[0].products[1].total, 2.99)
    assert.equal(res.body.data[1].totalPrice, 26.97)
    assert.equal(res.body.data[1].delivered, true)
    assert.equal(res.body.data[1].products[0].quantity, 3)
    assert.equal(res.body.data[1].products[0].name, 'Eggfruit Juice (500ml)')
    assert.equal(res.body.data[1].products[0].price, 8.99)
    assert.equal(res.body.data[1].products[0].total, 26.97)
  })
})

void describe('/rest/order-history/orders', () => {
  void it('GET all orders is forbidden for customers', async () => {
    const { token } = await login(app, {
      email: 'jim@' + config.get<string>('application.domain'),
      password: 'ncc-1701'
    })

    const res = await request(app)
      .get('/rest/order-history/orders')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })

    assert.equal(res.status, 403)
  })

  void it('GET all orders is forbidden for admin', async () => {
    const { token } = await login(app, {
      email: 'admin@' + config.get<string>('application.domain'),
      password: 'admin123'
    })

    const res = await request(app)
      .get('/rest/order-history/orders')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })

    assert.equal(res.status, 403)
  })

  void it('GET all orders for accountant', async () => {
    const { token } = await login(app, {
      email: 'accountant@' + config.get<string>('application.domain'),
      password: 'i am an awesome accountant'
    })

    const res = await request(app)
      .get('/rest/order-history/orders')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })

    assert.equal(res.status, 200)
  })
})

void describe('/rest/order-history/:id/delivery-status', () => {
  void it('PUT delivery status is forbidden for admin', async () => {
    const { token } = await login(app, {
      email: 'admin@' + config.get<string>('application.domain'),
      password: 'admin123'
    })

    const res = await request(app)
      .put('/rest/order-history/1/delivery-status')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ delivered: false })

    assert.equal(res.status, 403)
  })

  void it('PUT delivery status is forbidden for customer', async () => {
    const { token } = await login(app, {
      email: 'jim@' + config.get<string>('application.domain'),
      password: 'ncc-1701'
    })

    const res = await request(app)
      .put('/rest/order-history/1/delivery-status')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ delivered: false })

    assert.equal(res.status, 403)
  })

  void it('PUT delivery status is allowed for accountant', async () => {
    const { token } = await login(app, {
      email: 'accountant@' + config.get<string>('application.domain'),
      password: 'i am an awesome accountant'
    })

    const res = await request(app)
      .put('/rest/order-history/1/delivery-status')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ delivered: false })

    assert.equal(res.status, 200)
  })
})

void describe('/rest/order-history/:id/invoice', () => {
  const jimCredentials = { email: 'jim@' + config.get<string>('application.domain'), password: 'ncc-1701' }
  const adminCredentials = { email: 'admin@' + config.get<string>('application.domain'), password: 'admin123' }

  async function placeOrder (token: string) {
    const res = await request(app)
      .post('/rest/basket/2/checkout')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
    assert.equal(res.status, 200)
    return res.body.orderConfirmation as string
  }

  void it('GET own order invoice as PDF', async () => {
    const { token } = await login(app, jimCredentials)
    const orderId = await placeOrder(token)

    const res = await request(app)
      .get(`/rest/order-history/${orderId}/invoice`)
      .set({ Authorization: 'Bearer ' + token })
      .buffer(true)

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/pdf'))
  })

  void it('GET own order invoice with lowercase bearer scheme', async () => {
    const { token } = await login(app, jimCredentials)
    const orderId = await placeOrder(token)

    const res = await request(app)
      .get(`/rest/order-history/${orderId}/invoice`)
      .set({ Authorization: 'bearer ' + token })
      .buffer(true)

    assert.equal(res.status, 200)
  })

  void it('GET order history does not reveal the buyer account', async () => {
    const { token } = await login(app, jimCredentials)
    const orderId = await placeOrder(token)

    const res = await request(app)
      .get('/rest/order-history')
      .set({ Authorization: 'Bearer ' + token })

    assert.equal(res.status, 200)
    const order = res.body.data.find((o: { orderId: string }) => o.orderId === orderId)
    assert.ok(order)
    assert.equal(order.UserId, undefined)
  })

  void it('GET own order invoice is not cacheable by shared caches', async () => {
    const { token } = await login(app, jimCredentials)
    const orderId = await placeOrder(token)

    const res = await request(app)
      .get(`/rest/order-history/${orderId}/invoice`)
      .set({ Authorization: 'Bearer ' + token })
      .buffer(true)

    assert.equal(res.status, 200)
    assert.equal(res.headers['cache-control'], 'private, no-store')
  })

  void it('GET public order tracking does not reveal the buyer account', async () => {
    const { token } = await login(app, jimCredentials)
    const orderId = await placeOrder(token)

    const res = await request(app)
      .get(`/rest/track-order/${orderId}`)

    assert.equal(res.status, 200)
    assert.equal(res.body.data[0].orderId, orderId)
    assert.equal(res.body.data[0].UserId, undefined)
  })

  void it('GET order invoice without authentication fails with a 401 error', async () => {
    const { token } = await login(app, jimCredentials)
    const orderId = await placeOrder(token)

    const res = await request(app)
      .get(`/rest/order-history/${orderId}/invoice`)

    assert.equal(res.status, 401)
  })

  void it('GET order invoice of another customer fails with a 404 error', async () => {
    const { token: jimToken } = await login(app, jimCredentials)
    const orderId = await placeOrder(jimToken)
    const { token: adminToken } = await login(app, adminCredentials)

    const res = await request(app)
      .get(`/rest/order-history/${orderId}/invoice`)
      .set({ Authorization: 'Bearer ' + adminToken })

    assert.equal(res.status, 404)
  })

  void it('GET order invoice with manipulated order id fails with a 404 error', async () => {
    const { token } = await login(app, jimCredentials)

    const res = await request(app)
      .get('/rest/order-history/..%2F..%2Fftp%2Flegal/invoice')
      .set({ Authorization: 'Bearer ' + token })

    assert.equal(res.status, 404)
  })

  void it('GET order invoices are no longer served from the public /ftp folder', async () => {
    const { token } = await login(app, jimCredentials)
    const orderId = await placeOrder(token)

    const res = await request(app)
      .get(`/ftp/order_${orderId}.pdf`)

    assert.equal(res.status, 403)
  })
})
