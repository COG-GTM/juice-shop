/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import request from 'supertest'
import sinon from 'sinon'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import * as security from '../../lib/insecurity'
import { BasketItemModel } from '../../models/basketitem'
import { BasketModel } from '../../models/basket'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function newCustomer (email: string) {
  await register(app, { email, password: 'checkout123' })
  const { token, bid } = await login(app, { email, password: 'checkout123' })
  const userId: number = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).data.id
  const authHeader = { Authorization: `Bearer ${token}`, 'content-type': 'application/json' }
  return { authHeader, bid: bid as number, userId }
}

async function stockOf (authHeader: Record<string, string>, productId: number): Promise<number> {
  const res = await request(app).get('/api/Quantitys').set(authHeader)
  return res.body.data.find((q: { ProductId: number }) => q.ProductId === productId).quantity
}

async function balanceOf (authHeader: Record<string, string>): Promise<number> {
  const res = await request(app).get('/rest/wallet/balance').set(authHeader)
  return res.body.data
}

function orderFilesOf (email: string) {
  const prefix = `order_${security.hash(email).slice(0, 4)}-`
  return fs.readdirSync('ftp/').filter(file => file.startsWith(prefix))
}

async function fundWallet (authHeader: Record<string, string>, balance: number) {
  const cardRes = await request(app).post('/api/Cards').set(authHeader)
    .send({ fullName: 'Checkout Tester', cardNum: 1234567887654321, expMonth: 1, expYear: 2085 })
  assert.equal(cardRes.status, 201)
  const chargeRes = await request(app).put('/rest/wallet/balance').set(authHeader)
    .send({ balance, paymentId: cardRes.body.data.id })
  assert.equal(chargeRes.status, 200)
}

void describe('/rest/basket/:id/checkout with wallet payment', () => {
  void it('failing checkout leaves stock, basket and ftp folder unchanged', async () => {
    const email = 'broke.checkout@juice-sh.op'
    const { authHeader, bid, userId } = await newCustomer(email)
    const itemRes = await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: bid, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)
    const stockBefore = await stockOf(authHeader, 1)
    const filesBefore = orderFilesOf(email)

    const res = await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
      .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })
    assert.equal(res.status, 500)
    assert.ok(res.text.includes('Insufficient wallet balance.'))

    assert.equal(await stockOf(authHeader, 1), stockBefore)
    assert.deepEqual(orderFilesOf(email), filesBefore)
    const basketRes = await request(app).get(`/rest/basket/${bid}`).set(authHeader)
    assert.equal(basketRes.body.data.Products.length, 1)
  })

  void it('checkout with malformed coupon data has no side effects', async () => {
    const email = 'coupon.checkout@juice-sh.op'
    const { authHeader, bid, userId } = await newCustomer(email)
    await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: bid, ProductId: 1, quantity: 1 })
    const stockBefore = await stockOf(authHeader, 1)
    const filesBefore = orderFilesOf(email)

    const res = await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
      .send({ UserId: userId, couponData: { not: 'a string' } })
    assert.equal(res.status, 500)

    assert.equal(await stockOf(authHeader, 1), stockBefore)
    assert.deepEqual(orderFilesOf(email), filesBefore)
  })

  void it('parallel checkouts with a balance covering one order succeed exactly once', async () => {
    const { authHeader, bid, userId } = await newCustomer('racy.checkout@juice-sh.op')
    await fundWallet(authHeader, 2)
    await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: bid, ProductId: 1, quantity: 1 })
    const stockBefore = await stockOf(authHeader, 1)

    const results = await Promise.all(Array.from({ length: 20 }, async () =>
      await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
        .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })))

    assert.equal(results.filter(r => r.status === 200).length, 1)
    const balance = await balanceOf(authHeader)
    assert.ok(balance >= 0)
    assert.ok(Math.abs(balance - 0.01) < 1e-9)
    assert.equal(await stockOf(authHeader, 1), stockBefore - 1)
  })

  void it('parallel checkouts of separate baskets are limited by the wallet balance', async () => {
    const { authHeader, userId } = await newCustomer('wallet.guard@juice-sh.op')
    await fundWallet(authHeader, 2)
    const baskets = await Promise.all(Array.from({ length: 10 }, async () => {
      const basket = await BasketModel.create({ UserId: userId })
      await BasketItemModel.create({ BasketId: basket.id, ProductId: 1, quantity: 1 })
      return basket.id
    }))
    const stockBefore = await stockOf(authHeader, 1)

    const results = await Promise.all(baskets.map(async bid =>
      await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
        .send({ orderDetails: { paymentId: 'wallet' } })))

    assert.equal(results.filter(r => r.status === 200).length, 1)
    assert.equal(results.filter(r => r.text.includes('Insufficient wallet balance.')).length, 9)
    assert.ok(Math.abs(await balanceOf(authHeader) - 0.01) < 1e-9)
    assert.equal(await stockOf(authHeader, 1), stockBefore - 1)
  })

  for (const [label, quantity] of [['a fractional', 1.5], ['an unsafe integer', -1e20]] as const) {
    void it(`checkout with ${label} quantity has no side effects`, async () => {
      const email = `quantity${quantity}.checkout@juice-sh.op`
      const { authHeader, bid, userId } = await newCustomer(email)
      await fundWallet(authHeader, 10)
      await BasketItemModel.create({ BasketId: bid, ProductId: 1, quantity })
      const stockBefore = await stockOf(authHeader, 1)
      const filesBefore = orderFilesOf(email)

      const res = await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
        .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })
      assert.equal(res.status, 500)

      assert.equal(await balanceOf(authHeader), 10)
      assert.equal(await stockOf(authHeader, 1), stockBefore)
      assert.deepEqual(orderFilesOf(email), filesBefore)
    })
  }

  void it('error after the wallet debit rolls back debit, stock and bonus', async () => {
    const email = 'rollback.checkout@juice-sh.op'
    const { authHeader, bid, userId } = await newCustomer(email)
    await fundWallet(authHeader, 10)
    const productRes = await request(app).get('/api/Products/3')
    assert.ok(Math.round(productRes.body.data.price / 10) > 0)
    await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: bid, ProductId: 3, quantity: 1 })
    const stockBefore = await stockOf(authHeader, 3)
    const filesBefore = orderFilesOf(email)

    const destroy = sinon.stub(BasketItemModel, 'destroy').rejects(new Error('Simulated failure'))
    let res
    try {
      res = await request(app).post(`/rest/basket/${bid}/checkout`).set(authHeader)
        .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })
    } finally {
      destroy.restore()
    }
    assert.equal(res.status, 500)
    assert.ok(destroy.calledOnce)

    assert.equal(await balanceOf(authHeader), 10)
    assert.equal(await stockOf(authHeader, 3), stockBefore)
    assert.deepEqual(orderFilesOf(email), filesBefore)
    const basketRes = await request(app).get(`/rest/basket/${bid}`).set(authHeader)
    assert.equal(basketRes.body.data.Products.length, 1)
  })
})
