/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import request from 'supertest'
import type { Express } from 'express'
import type { Sequelize } from 'sequelize'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import * as security from '../../lib/insecurity'

let app: Express
let sequelize: Sequelize

async function newCustomer (email: string) {
  const registration = await register(app, { email, password: 'ncc-1701' })
  const { token, bid } = await login(app, { email, password: 'ncc-1701' })
  return {
    userId: registration.body.data.id as number,
    basketId: bid as number,
    authHeader: { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
  }
}

async function stockOf (productId: number) {
  const row = await sequelize.models.Quantity.findOne({ where: { ProductId: productId } })
  return row?.get('quantity') as number
}

async function walletBalanceOf (userId: number) {
  const row = await sequelize.models.Wallet.findOne({ where: { UserId: userId } })
  return row?.get('balance') as number
}

function orderPdfCountOf (email: string) {
  return fs.readdirSync('ftp/').filter(file => file.startsWith(`order_${security.hash(email).slice(0, 4)}-`)).length
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  sequelize = result.sequelize
}, { timeout: 60000 })

void describe('/rest/basket/:id/checkout with wallet payment', () => {
  void it('POST checkout with insufficient wallet balance changes neither stock nor basket and writes no PDF', async () => {
    const { userId, basketId, authHeader } = await newCustomer('broke.customer@juice-sh.op')
    const itemRes = await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: basketId, ProductId: 1, quantity: 3 })
    assert.equal(itemRes.status, 200)

    const stockBefore = await stockOf(1)
    const pdfsBefore = orderPdfCountOf('broke.customer@juice-sh.op')

    const res = await request(app)
      .post(`/rest/basket/${basketId}/checkout`)
      .set(authHeader)
      .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })
    assert.equal(res.status, 500)
    assert.ok(res.text.includes('Insufficient wallet balance.'))

    assert.equal(await stockOf(1), stockBefore)
    assert.equal(await sequelize.models.BasketItem.count({ where: { BasketId: basketId } }), 1)
    assert.equal(await walletBalanceOf(userId), 0)
    assert.equal(orderPdfCountOf('broke.customer@juice-sh.op'), pdfsBefore)
  })

  void it('POST parallel checkouts cannot spend the same wallet balance twice', async () => {
    const { userId, basketId, authHeader } = await newCustomer('racing.customer@juice-sh.op')
    const itemRes = await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: basketId, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)

    const product = await sequelize.models.Product.findByPk(1)
    const price = product?.get('price') as number
    await sequelize.models.Wallet.update({ balance: price }, { where: { UserId: userId }, validate: false })
    const stockBefore = await stockOf(1)

    const responses = await Promise.all(Array.from({ length: 5 }, async () => await request(app)
      .post(`/rest/basket/${basketId}/checkout`)
      .set(authHeader)
      .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })))

    assert.ok(responses.some(res => res.status === 200))
    assert.equal(await stockOf(1), stockBefore - 1)
    assert.equal(await walletBalanceOf(userId), Math.round(price / 10))
    assert.equal(await sequelize.models.BasketItem.count({ where: { BasketId: basketId } }), 0)
  })

  void it('POST parallel checkouts of one basket charge a well-funded wallet only once', async () => {
    const { userId, basketId, authHeader } = await newCustomer('double.clicker@juice-sh.op')
    const itemRes = await request(app).post('/api/BasketItems').set(authHeader).send({ BasketId: basketId, ProductId: 3, quantity: 1 })
    assert.equal(itemRes.status, 200)

    const product = await sequelize.models.Product.findByPk(3)
    const price = product?.get('price') as number
    const bonus = Math.round(price / 10)
    assert.ok(bonus > 0)
    await sequelize.models.Wallet.update({ balance: price * 10 }, { where: { UserId: userId }, validate: false })
    const stockBefore = await stockOf(3)

    const responses = await Promise.all(Array.from({ length: 5 }, async () => await request(app)
      .post(`/rest/basket/${basketId}/checkout`)
      .set(authHeader)
      .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })))

    assert.ok(responses.some(res => res.status === 200 && typeof res.body.orderConfirmation === 'string'))
    assert.equal(await stockOf(3), stockBefore - 1)
    assert.ok(Math.abs(await walletBalanceOf(userId) - (price * 9 + bonus)) < 0.000001)
  })

  void it('POST checkout that fails after the wallet debit rolls the debit back', async () => {
    const { userId, basketId, authHeader } = await newCustomer('rollback.customer@juice-sh.op')
    await sequelize.models.BasketItem.create({ BasketId: basketId, ProductId: 3, quantity: 1.5 })
    await sequelize.models.Wallet.update({ balance: 100 }, { where: { UserId: userId } })
    const stockBefore = await stockOf(3)

    const res = await request(app)
      .post(`/rest/basket/${basketId}/checkout`)
      .set(authHeader)
      .send({ UserId: userId, orderDetails: { paymentId: 'wallet' } })
    assert.equal(res.status, 500)

    assert.equal(await walletBalanceOf(userId), 100)
    assert.equal(await stockOf(3), stockBefore)
    assert.equal(await sequelize.models.BasketItem.count({ where: { BasketId: basketId } }), 1)
  })
})
