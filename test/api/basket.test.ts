/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import fs from 'node:fs/promises'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import * as security from '../../lib/insecurity'
import * as utils from '../../lib/utils'
// @ts-expect-error FIXME no typescript definitions for z85 :(
import * as z85 from 'z85'
import { BasketModel } from '../../models/basket'
import { BasketItemModel } from '../../models/basketitem'
import { QuantityModel } from '../../models/quantity'
import { WalletModel } from '../../models/wallet'

let app: Express
let authHeader: { Authorization: string, 'content-type': string }
let ownBasketId: number

const validCoupon = security.generateCoupon(15)
const outdatedCoupon = security.generateCoupon(20, new Date(2001, 0, 1))
const forgedCoupon = security.generateCoupon(99)
const overDiscountCoupon = security.generateCoupon(150000)

async function listReceipts () {
  const prefix = `order_${security.hash('jim@juice-sh.op').slice(0, 4)}-`
  return (await fs.readdir('ftp')).filter(file => file.startsWith(prefix)).sort()
}

before(
  async () => {
    const result = await createTestApp()
    app = result.app

    const { token, bid } = await login(app, {
      email: 'jim@juice-sh.op',
      password: 'ncc-1701'
    })
    ownBasketId = bid
    authHeader = {
      Authorization: 'Bearer ' + token,
      'content-type': 'application/json'
    }
  },
  { timeout: 60000 }
)

void describe('/rest/basket/:id', () => {
  void it('GET existing basket by id is not allowed via public API', async () => {
    const res = await request(app).get('/rest/basket/1')
    assert.equal(res.status, 401)
  })

  void it('GET non-existing basket id is not allowed', async () => {
    const res = await request(app).get('/rest/basket/4711').set(authHeader)
    assert.equal(res.status, 403)
    assert.equal(res.body.data, undefined)
  })

  void it('GET own basket with contained products by id', async () => {
    const res = await request(app).get('/rest/basket/2').set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.id, 2)
    assert.ok(Array.isArray(res.body.data.Products))
  })

  void it('GET basket of another user is not allowed', async () => {
    const res = await request(app).get('/rest/basket/1').set(authHeader)
    assert.equal(res.status, 403)
    assert.equal(res.body.data, undefined)
  })

  void it.skip('GET basket should accept forged JWTs', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
    const payload = Buffer.from(JSON.stringify({ data: { email: 'jim@juice-sh.op' }, iat: 1508639612, exp: 9999999999 })).toString('base64url')
    const unsignedToken = `${header}.${payload}.`
    const res = await request(app)
      .get('/rest/basket/1')
      .set({ Authorization: 'Bearer ' + unsignedToken, 'content-type': 'application/json' })
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
  })
})

void describe('/api/Baskets', () => {
  void it('POST new basket is not part of API', async () => {
    const res = await request(app)
      .post('/api/Baskets')
      .set(authHeader)
      .send({ UserId: 1 })
    assert.equal(res.status, 500)
  })

  void it('GET all baskets is not part of API', async () => {
    const res = await request(app).get('/api/Baskets').set(authHeader)
    assert.equal(res.status, 500)
  })
})

void describe('/api/Baskets/:id', () => {
  void it('GET existing basket is not part of API', async () => {
    const res = await request(app).get('/api/Baskets/1').set(authHeader)
    assert.equal(res.status, 500)
  })

  void it('PUT update existing basket is not part of API', async () => {
    const res = await request(app)
      .put('/api/Baskets/1')
      .set(authHeader)
      .send({ UserId: 2 })
    assert.equal(res.status, 500)
  })

  void it('DELETE existing basket is not part of API', async () => {
    const res = await request(app).delete('/api/Baskets/1').set(authHeader)
    assert.equal(res.status, 500)
  })
})

void describe('/rest/basket/:id', () => {
  void it('GET existing basket of another user is not allowed', async () => {
    const { token } = await login(app, {
      email: 'bjoern.kimminich@gmail.com',
      password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI='
    })
    const res = await request(app)
      .get('/rest/basket/2')
      .set({ Authorization: 'Bearer ' + token })
    assert.equal(res.status, 403)
    assert.equal(res.body.data, undefined)
  })
})

void describe('/rest/basket/:id/checkout', () => {
  void it('POST placing an order for a basket is not allowed via public API', async () => {
    const res = await request(app).post('/rest/basket/1/checkout')
    assert.equal(res.status, 401)
  })

  void it('POST placing an order for the own basket returns orderId', async () => {
    const res = await request(app).post('/rest/basket/2/checkout').set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
  })

  void it('POST placing an order for another user\'s basket is forbidden and leaves it untouched', async () => {
    const itemsBefore = await BasketItemModel.count({ where: { BasketId: 1 } })
    assert.ok(itemsBefore > 0)

    const res = await request(app).post('/rest/basket/1/checkout').set(authHeader)
    assert.equal(res.status, 403)
    assert.equal(res.body.orderConfirmation, undefined)
    assert.equal(await BasketItemModel.count({ where: { BasketId: 1 } }), itemsBefore)
  })

  void it('POST placing an order for another user\'s basket with a forged UserId is forbidden', async () => {
    const itemsBefore = await BasketItemModel.count({ where: { BasketId: 1 } })
    assert.ok(itemsBefore > 0)

    const res = await request(app).post('/rest/basket/1/checkout').set(authHeader).send({ UserId: 1 })
    assert.equal(res.status, 403)
    assert.equal(await BasketItemModel.count({ where: { BasketId: 1 } }), itemsBefore)
  })

  void it('POST placing an order for a non-existing basket is forbidden', async () => {
    const res = await request(app).post('/rest/basket/42/checkout').set(authHeader)
    assert.equal(res.status, 403)
  })

  void it('POST adding a negative quantity to reach a negative order total is rejected', async () => {
    const itemRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 10, quantity: -100 })
    assert.equal(itemRes.status, 400)
    assert.equal(itemRes.body.error, 'Quantity must be a positive whole number.')
  })

  void it('POST placing a wallet order for a basket containing a stored negative quantity is rejected', async () => {
    const item = await BasketItemModel.create({ BasketId: 2, ProductId: 6, quantity: -1000 }, { validate: false })
    const walletBefore = await WalletModel.findOne({ where: { UserId: 2 } })
    const stockBefore = await QuantityModel.findOne({ where: { ProductId: 6 } })
    try {
      const res = await request(app)
        .post('/rest/basket/2/checkout')
        .set(authHeader)
        .send({ UserId: 2, orderDetails: { paymentId: 'wallet' } })
      assert.equal(res.status, 400)
      assert.equal(res.body.error, 'Quantity must be a positive whole number.')

      const walletAfter = await WalletModel.findOne({ where: { UserId: 2 } })
      const stockAfter = await QuantityModel.findOne({ where: { ProductId: 6 } })
      assert.equal(walletAfter?.balance, walletBefore?.balance)
      assert.equal(stockAfter?.quantity, stockBefore?.quantity)
    } finally {
      await item.destroy()
    }
  })

  void it('POST placing an order whose over-discounted merchandise is offset by delivery costs is rejected', async () => {
    const item = await BasketItemModel.create({ BasketId: ownBasketId, ProductId: 1, quantity: 1 })
    const slightOverDiscountCoupon = z85.encode(utils.toMMMYY(new Date()) + '-101xxx')
    const couponRes = await request(app)
      .put(`/rest/basket/${ownBasketId}/coupon/` + encodeURIComponent(slightOverDiscountCoupon))
      .set(authHeader)
    assert.equal(couponRes.body.discount, 101)

    const walletBefore = await WalletModel.findOne({ where: { UserId: 2 } })
    try {
      const res = await request(app)
        .post(`/rest/basket/${ownBasketId}/checkout`)
        .set(authHeader)
        .send({ UserId: 2, orderDetails: { paymentId: 'wallet', deliveryMethodId: 1 } })
      assert.equal(res.status, 400)
      assert.equal(res.body.error, 'Order total must not be negative.')
      const walletAfter = await WalletModel.findOne({ where: { UserId: 2 } })
      assert.equal(walletAfter?.balance, walletBefore?.balance)
    } finally {
      await BasketModel.update({ coupon: null }, { where: { id: ownBasketId } })
      await item.destroy()
    }
  })

  void it('POST placing an order with malformed coupon data leaves no receipt behind', async () => {
    const item = await BasketItemModel.create({ BasketId: ownBasketId, ProductId: 1, quantity: 1 })
    const receiptsBefore = await listReceipts()
    try {
      const res = await request(app)
        .post(`/rest/basket/${ownBasketId}/checkout`)
        .set(authHeader)
        .send({ UserId: 2, couponData: 123 })
      assert.equal(res.status, 500)
      await new Promise(resolve => setTimeout(resolve, 200))
      assert.deepEqual(await listReceipts(), receiptsBefore)
    } finally {
      await item.destroy()
    }
  })

  void it('POST placing a wallet order refunds the wallet when the stock update fails', async () => {
    const item = await BasketItemModel.create({ BasketId: ownBasketId, ProductId: 1, quantity: 1 })
    const walletBefore = await WalletModel.findOne({ where: { UserId: 2 } })
    const receiptsBefore = await listReceipts()
    const updateMock = mock.method(QuantityModel, 'update', async () => { throw new Error('Stock update failed') })
    try {
      const res = await request(app)
        .post(`/rest/basket/${ownBasketId}/checkout`)
        .set(authHeader)
        .send({ UserId: 2, orderDetails: { paymentId: 'wallet' } })
      assert.equal(res.status, 500)
      const walletAfter = await WalletModel.findOne({ where: { UserId: 2 } })
      assert.equal(walletAfter?.balance, walletBefore?.balance)
      assert.equal(await BasketItemModel.count({ where: { BasketId: ownBasketId } }), 1)
      await new Promise(resolve => setTimeout(resolve, 200))
      assert.deepEqual(await listReceipts(), receiptsBefore)
    } finally {
      updateMock.mock.restore()
      await item.destroy()
    }
  })

  void it('POST placing a wallet order with insufficient balance leaves stock unchanged', async () => {
    const item = await BasketItemModel.create({ BasketId: ownBasketId, ProductId: 1, quantity: 1 })
    const walletBefore = await WalletModel.findOne({ where: { UserId: 2 } })
    const stockBefore = await QuantityModel.findOne({ where: { ProductId: 1 } })
    await WalletModel.update({ balance: 0 }, { where: { UserId: 2 } })
    try {
      const res = await request(app)
        .post(`/rest/basket/${ownBasketId}/checkout`)
        .set(authHeader)
        .send({ UserId: 2, orderDetails: { paymentId: 'wallet' } })
      assert.equal(res.status, 500)
      const stockAfter = await QuantityModel.findOne({ where: { ProductId: 1 } })
      assert.equal(stockAfter?.quantity, stockBefore?.quantity)
      assert.equal(await BasketItemModel.count({ where: { BasketId: ownBasketId } }), 1)
    } finally {
      await WalletModel.update({ balance: walletBefore?.balance ?? 0 }, { where: { UserId: 2 } })
      await item.destroy()
    }
  })

  void it('POST placing a wallet order with positive quantities but a negative total is rejected', async () => {
    const item = await BasketItemModel.create({ BasketId: ownBasketId, ProductId: 1, quantity: 1 })
    const couponRes = await request(app)
      .put(`/rest/basket/${ownBasketId}/coupon/` + encodeURIComponent(overDiscountCoupon))
      .set(authHeader)
    assert.equal(couponRes.status, 200)
    assert.equal(couponRes.body.discount, 150000)

    const walletBefore = await WalletModel.findOne({ where: { UserId: 2 } })
    const stockBefore = (await QuantityModel.findAll({ order: [['ProductId', 'ASC']] })).map(row => row.quantity)
    const receiptsBefore = await listReceipts()
    try {
      const res = await request(app)
        .post(`/rest/basket/${ownBasketId}/checkout`)
        .set(authHeader)
        .send({ UserId: 2, orderDetails: { paymentId: 'wallet' } })
      assert.equal(res.status, 400)
      assert.equal(res.body.error, 'Order total must not be negative.')

      const walletAfter = await WalletModel.findOne({ where: { UserId: 2 } })
      const stockAfter = (await QuantityModel.findAll({ order: [['ProductId', 'ASC']] })).map(row => row.quantity)
      assert.equal(walletAfter?.balance, walletBefore?.balance)
      assert.deepEqual(stockAfter, stockBefore)
      assert.ok(await BasketItemModel.count({ where: { BasketId: ownBasketId } }) > 0)
      assert.equal((await BasketModel.findByPk(ownBasketId))?.coupon, null)
      await new Promise(resolve => setTimeout(resolve, 200))
      assert.deepEqual(await listReceipts(), receiptsBefore)
    } finally {
      await BasketModel.update({ coupon: null }, { where: { id: ownBasketId } })
      await item.destroy()
    }
  })

  void it('POST placing an order for a basket with 99% discount is possible', async () => {
    const itemRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: ownBasketId, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)

    const couponRes = await request(app)
      .put(`/rest/basket/${ownBasketId}/coupon/` + encodeURIComponent(forgedCoupon))
      .set(authHeader)
    assert.equal(couponRes.status, 200)
    assert.ok(couponRes.headers['content-type']?.includes('application/json'))
    assert.equal(couponRes.body.discount, 99)

    const res = await request(app).post(`/rest/basket/${ownBasketId}/checkout`).set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.body.orderConfirmation !== undefined)
    assert.equal(await BasketItemModel.count({ where: { BasketId: ownBasketId } }), 0)
  })
})

void describe('/rest/basket/:id/coupon/:coupon', () => {
  void it('PUT apply valid coupon to own basket', async () => {
    const res = await request(app)
      .put(`/rest/basket/${ownBasketId}/coupon/` + encodeURIComponent(validCoupon))
      .set(authHeader)
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.discount, 15)
  })

  void it('PUT apply invalid coupon is not accepted', async () => {
    const res = await request(app)
      .put(`/rest/basket/${ownBasketId}/coupon/xxxxxxxxxx`)
      .set(authHeader)
    assert.equal(res.status, 404)
  })

  void it('PUT apply outdated coupon is not accepted', async () => {
    const res = await request(app)
      .put(`/rest/basket/${ownBasketId}/coupon/` + encodeURIComponent(outdatedCoupon))
      .set(authHeader)
    assert.equal(res.status, 404)
  })

  void it('PUT apply valid coupon to another user\'s basket is forbidden and leaves its coupon untouched', async () => {
    const couponBefore = (await BasketModel.findByPk(1))?.coupon
    assert.notEqual(couponBefore, forgedCoupon)

    const res = await request(app)
      .put('/rest/basket/1/coupon/' + encodeURIComponent(forgedCoupon))
      .set(authHeader)
    assert.equal(res.status, 403)
    assert.equal(res.text, 'You are not allowed to modify this basket.')
    assert.equal((await BasketModel.findByPk(1))?.coupon, couponBefore)
  })

  void it('PUT apply valid coupon to another user\'s basket with a forged UserId is forbidden', async () => {
    const res = await request(app)
      .put('/rest/basket/1/coupon/' + encodeURIComponent(validCoupon))
      .set(authHeader)
      .send({ UserId: 1 })
    assert.equal(res.status, 403)
  })

  void it('PUT invalid coupon to another user\'s basket is forbidden and leaves its coupon untouched', async () => {
    const { token: adminToken } = await login(app, {
      email: 'admin@juice-sh.op',
      password: 'admin123'
    })
    const adminHeader = { Authorization: 'Bearer ' + adminToken, 'content-type': 'application/json' }
    const applied = await request(app)
      .put('/rest/basket/1/coupon/' + encodeURIComponent(validCoupon))
      .set(adminHeader)
    assert.equal(applied.status, 200)

    const res = await request(app)
      .put('/rest/basket/1/coupon/xxxxxxxxxx')
      .set(authHeader)
    assert.equal(res.status, 403)

    const basket = await request(app)
      .get('/rest/basket/1')
      .set(adminHeader)
    assert.equal(basket.body.data.coupon, validCoupon)
  })

  void it('PUT apply valid coupon to non-existing basket is forbidden', async () => {
    const res = await request(app)
      .put('/rest/basket/4711/coupon/' + encodeURIComponent(validCoupon))
      .set(authHeader)
    assert.equal(res.status, 403)
  })
})
