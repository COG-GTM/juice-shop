/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import config from 'config'
import { Op } from 'sequelize'
import type { Express, Request, Response, NextFunction } from 'express'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'
import * as utils from '../../lib/utils'
import { UserModel } from '../../models/user'
import { BasketModel } from '../../models/basket'
import { WalletModel } from '../../models/wallet'
import { QuantityModel } from '../../models/quantity'
import { BasketItemModel } from '../../models/basketitem'
import { CaptchaModel } from '../../models/captcha'
import { ImageCaptchaModel } from '../../models/imageCaptcha'
import { MemoryModel } from '../../models/memory'
import { placeOrder } from '../../routes/order'
import { dataExport } from '../../routes/dataExport'
import * as db from '../../data/mongodb'
import * as models from '../../models/index'

let app: Express
const domain = config.get<string>('application.domain')

interface Session { token: string, bid: number, id: number, header: { Authorization: string, 'content-type': string } }

async function sessionFor (email: string): Promise<Session> {
  const user = await UserModel.findOne({ where: { email } })
  assert.ok(user, `no user ${email}`)
  const [basket] = await BasketModel.findOrCreate({ where: { UserId: user.id } })
  const authenticatedUser = { ...utils.queryResultToJson(user), bid: basket.id }
  const token = security.authorize(authenticatedUser)
  security.authenticatedUsers.put(token, authenticatedUser)
  return { token, bid: basket.id, id: user.id, header: { Authorization: 'Bearer ' + token, 'content-type': 'application/json' } }
}

async function newCustomer (email: string): Promise<Session> {
  await UserModel.create({ email, password: crypto.randomUUID() })
  return await sessionFor(email)
}

async function addItem (session: Session, ProductId: number, quantity: number) {
  const res = await request(app).post('/api/BasketItems').set(session.header).send({ BasketId: session.bid, ProductId, quantity })
  assert.equal(res.status, 200)
  return res.body.data
}

async function firstCardId (session: Session) {
  const res = await request(app).get('/api/Cards').set(session.header)
  return res.body.data[0].id
}

async function walletBalance (UserId: number) {
  return (await WalletModel.findOne({ where: { UserId } }))?.balance
}

function invokeHandler (handler: (req: Request, res: Response, next: NextFunction) => unknown, req: Record<string, unknown>) {
  return new Promise<{ status: number, body: any }>((resolve) => {
    let status = 200
    const res = {
      status (code: number) { status = code; return res },
      json (body: unknown) { resolve({ status, body }) },
      send (body: unknown) { resolve({ status, body }) }
    }
    void handler({ cookies: {}, __: (s: string) => s, socket: {}, protocol: 'http', get: () => 'localhost', ...req } as unknown as Request, res as unknown as Response, (error?: unknown) => { resolve({ status: 500, body: error }) })
  })
}

let jim: Session
let demo: Session

before(async () => {
  const result = await createTestApp()
  app = result.app
  jim = await sessionFor(`jim@${domain}`)
  demo = await sessionFor('demo')
}, { timeout: 60000 })

void describe('basket ownership', () => {
  void it('GET another customer\'s basket is refused', async () => {
    const res = await request(app).get('/rest/basket/1').set(jim.header)
    assert.equal(res.status, 403)
  })

  void it('PUT coupon on another customer\'s basket is refused', async () => {
    const res = await request(app).put('/rest/basket/1/coupon/' + encodeURIComponent(security.generateCoupon(15))).set(jim.header)
    assert.equal(res.status, 403)
  })

  void it('POST checkout of another customer\'s basket is refused', async () => {
    const res = await request(app).post('/rest/basket/1/checkout').set(jim.header).send({ orderDetails: { paymentId: await firstCardId(jim) } })
    assert.equal(res.status, 403)
  })

  void it('POST basket item with duplicate BasketId keys never lands in another basket', async () => {
    const res = await request(app).post('/api/BasketItems').set(jim.header)
      .send(`{"ProductId":1,"BasketId":"${jim.bid}","quantity":1,"BasketId":"1"}`)
    assert.equal(res.status, 400)
    assert.equal(await BasketItemModel.count({ where: { BasketId: 1, ProductId: 1, quantity: 1 } }), 0)
  })

  void it('PUT quantity of another customer\'s basket item is refused', async () => {
    const item = await BasketItemModel.findOne({ where: { BasketId: 1 } })
    assert.ok(item)
    const res = await request(app).put('/api/BasketItems/' + item.id).set(jim.header).send({ quantity: 1 })
    assert.equal(res.status, 403)
    assert.equal((await BasketItemModel.findByPk(item.id))?.quantity, item.quantity)
  })

  void it('POST basket item still reaches the own basket after a session refresh without a basket id', async () => {
    const user = await UserModel.findByPk(jim.id)
    assert.ok(user)
    const refreshedUser = utils.queryResultToJson(user)
    const token = security.authorize(refreshedUser)
    security.authenticatedUsers.put(token, refreshedUser)
    const res = await request(app).post('/api/BasketItems').set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' }).send({ BasketId: jim.bid, ProductId: 5, quantity: 1 })
    assert.equal(res.status, 200)
    assert.equal(res.body.data.BasketId, jim.bid)
    await BasketItemModel.destroy({ where: { id: res.body.data.id } })
  })
})

void describe('basket quantities', () => {
  void it('POST basket item with negative quantity is refused', async () => {
    const res = await request(app).post('/api/BasketItems').set(jim.header).send({ BasketId: jim.bid, ProductId: 1, quantity: -100 })
    assert.equal(res.status, 400)
  })

  void it('PUT basket item to negative quantity is refused', async () => {
    const item = await addItem(jim, 6, 1)
    const res = await request(app).put('/api/BasketItems/' + item.id).set(jim.header).send({ quantity: -100 })
    assert.equal(res.status, 400)
    await BasketItemModel.destroy({ where: { id: item.id } })
  })

  void it('PUT basket item quantity for a product without stock record fails without crashing the server', async () => {
    const stock = await QuantityModel.findOne({ where: { ProductId: 7 } })
    assert.ok(stock)
    await stock.destroy()
    const item = await BasketItemModel.create({ BasketId: jim.bid, ProductId: 7, quantity: 1 })
    const res = await request(app).put('/api/BasketItems/' + item.id).set(jim.header).send({ quantity: 2 }).timeout(5000)
    await item.destroy()
    await QuantityModel.create({ ProductId: 7, quantity: stock.quantity, limitPerUser: stock.limitPerUser })
    assert.equal(res.status, 500)
  })

  void it('POST checkout of a basket with negative total does not credit the wallet', async () => {
    const item = await BasketItemModel.create({ BasketId: jim.bid, ProductId: 2, quantity: -10 })
    const before = await walletBalance(jim.id)
    const res = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(jim.header).send({ orderDetails: { paymentId: 'wallet' } })
    assert.equal(res.status, 400)
    assert.equal(await walletBalance(jim.id), before)
    await item.destroy()
  })
})

void describe('checkout payment', () => {
  void it('POST checkout without a payment method is refused and credits no bonus points', async () => {
    await addItem(jim, 3, 1)
    const before = await walletBalance(jim.id)
    const res = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(jim.header).send({})
    assert.equal(res.status, 402)
    assert.equal(res.body.error.message, 'Payment not accepted.')
    assert.equal(await walletBalance(jim.id), before)
    await BasketItemModel.destroy({ where: { BasketId: jim.bid } })
  })

  void it('POST checkout charges the signed-in customer\'s wallet, never the UserId in the request body', async () => {
    await addItem(jim, 1, 1)
    const jimBefore = await walletBalance(jim.id) as number
    const demoBefore = await walletBalance(demo.id)
    const res = await invokeHandler(placeOrder(), {
      params: { id: String(jim.bid) },
      headers: { authorization: 'Bearer ' + jim.token },
      body: { UserId: demo.id, orderDetails: { paymentId: 'wallet' } }
    })
    assert.equal(res.status, 200)
    assert.equal(await walletBalance(demo.id), demoBefore)
    assert.ok((await walletBalance(jim.id) as number) < jimBefore)
  })

  void it('POST checkout ignores expired campaign coupons and keeps the order PDF out of the public FTP folder', async () => {
    await addItem(jim, 1, 2)
    const campaignCoupon = Buffer.from(`WMNSDY2019-${new Date('Mar 08, 2019 00:00:00 GMT+0100').getTime()}`).toString('base64')
    const res = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(jim.header)
      .send({ couponData: campaignCoupon, orderDetails: { paymentId: await firstCardId(jim) } })
    assert.equal(res.status, 200)
    const orderId = res.body.orderConfirmation
    assert.equal(fs.existsSync(path.join('ftp', `order_${orderId}.pdf`)), false)
    const history = await request(app).get('/rest/order-history').set(jim.header)
    const order = history.body.data.find((o: { orderId: string }) => o.orderId === orderId)
    assert.equal(order.promotionalAmount, '0')
  })

  void it('concurrent wallet checkouts cannot overdraw the wallet', async () => {
    await WalletModel.update({ balance: 10 }, { where: { UserId: demo.id } })
    await addItem(demo, 1, 3)
    const send = async () => await request(app).post(`/rest/basket/${demo.bid}/checkout`).set(demo.header).send({ orderDetails: { paymentId: 'wallet' } })
    const results = await Promise.all([send(), send(), send()])
    assert.ok((await walletBalance(demo.id) as number) >= 0)
    assert.equal(results.filter(r => r.status === 200).length, 1)
  })

  void it('failed wallet checkout does not reduce stock', async () => {
    const shopper = await newCustomer(`stock.check@${domain}`)
    await addItem(shopper, 1, 1)
    const stockBefore = (await QuantityModel.findOne({ where: { ProductId: 1 } }))?.quantity
    const res = await request(app).post(`/rest/basket/${shopper.bid}/checkout`).set(shopper.header).send({ orderDetails: { paymentId: 'wallet' } })
    assert.notEqual(res.status, 200)
    assert.equal((await QuantityModel.findOne({ where: { ProductId: 1 } }))?.quantity, stockBefore)
  })
})

void describe('checkout persistence', () => {
  void it('POST checkout that fails to record the order keeps the wallet and the basket unchanged', async () => {
    await WalletModel.update({ balance: 1000 }, { where: { UserId: jim.id } })
    await addItem(jim, 1, 1)
    const insert = db.ordersCollection.insert
    db.ordersCollection.insert = async () => { throw new Error('order store unavailable') }
    try {
      const res = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(jim.header).send({ orderDetails: { paymentId: 'wallet' } })
      assert.equal(res.status, 500)
    } finally {
      db.ordersCollection.insert = insert
    }
    assert.equal(await walletBalance(jim.id), 1000)
    assert.equal(await BasketItemModel.count({ where: { BasketId: jim.bid } }), 1)
    await BasketItemModel.destroy({ where: { BasketId: jim.bid } })
  })

  void it('POST checkout whose transaction fails to commit leaves no order behind', async () => {
    await WalletModel.update({ balance: 1000 }, { where: { UserId: jim.id } })
    await addItem(jim, 1, 1)
    const ordersBefore = (await db.ordersCollection.find({ UserId: jim.id })).length
    const transaction = models.sequelize.transaction
    models.sequelize.transaction = (async (callback: (t: undefined) => Promise<unknown>) => {
      await callback(undefined)
      throw new Error('commit failed')
    }) as any
    try {
      const res = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(jim.header).send({ orderDetails: { paymentId: 'wallet' } })
      assert.equal(res.status, 500)
    } finally {
      models.sequelize.transaction = transaction
    }
    assert.equal((await db.ordersCollection.find({ UserId: jim.id })).length, ordersBefore)
    await WalletModel.update({ balance: 1000 }, { where: { UserId: jim.id } })
    await BasketItemModel.destroy({ where: { BasketId: jim.bid } })
  })
})

void describe('order confirmations', () => {
  void it('GET order confirmation PDF is served to the buyer only', async () => {
    await addItem(jim, 1, 1)
    const checkout = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(jim.header).send({ orderDetails: { paymentId: await firstCardId(jim) } })
    assert.equal(checkout.status, 200)
    const orderId = checkout.body.orderConfirmation
    const own = await request(app).get('/rest/order-confirmation/' + orderId).set(jim.header)
    assert.equal(own.status, 200)
    assert.equal(own.headers['content-type'], 'application/pdf')
    const foreign = await request(app).get('/rest/order-confirmation/' + orderId).set(demo.header)
    assert.equal(foreign.status, 404)
  })

  void it('POST checkout reports success when the confirmation PDF cannot be written', async () => {
    await addItem(jim, 1, 1)
    const createWriteStream = fs.createWriteStream
    fs.createWriteStream = ((...args: Parameters<typeof fs.createWriteStream>) => createWriteStream(path.join('data', 'missing-dir', 'order.pdf'), args[1])) as typeof fs.createWriteStream
    let checkout
    try {
      checkout = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(jim.header).send({ orderDetails: { paymentId: await firstCardId(jim) } })
    } finally {
      fs.createWriteStream = createWriteStream
    }
    assert.equal(checkout.status, 200)
    assert.ok(await db.ordersCollection.findOne({ orderId: checkout.body.orderConfirmation, UserId: jim.id }))
  })

  void it('GET public order tracking does not reveal the buyer\'s account id', async () => {
    const res = await request(app).get('/rest/track-order/%27%20%7C%7C%20true%20%7C%7C%20%27')
    assert.equal(res.status, 200)
    assert.ok(res.body.data.length > 0)
    for (const order of res.body.data) {
      assert.equal(order.UserId, undefined)
    }
  })
})

void describe('wallet top-up', () => {
  void it('PUT wallet top-up above the allowed amount is refused', async () => {
    const before = await walletBalance(demo.id)
    const res = await request(app).put('/rest/wallet/balance').set(demo.header).send({ balance: 1000000, paymentId: await firstCardId(demo) })
    assert.ok(res.status >= 400)
    assert.equal(await walletBalance(demo.id), before)
  })

  void it('PUT wallet top-up with a negative amount is refused', async () => {
    const before = await walletBalance(demo.id)
    const res = await request(app).put('/rest/wallet/balance').set(demo.header).send({ balance: -50, paymentId: await firstCardId(demo) })
    assert.ok(res.status >= 400)
    assert.equal(await walletBalance(demo.id), before)
  })
})

void describe('order ownership', () => {
  void it('order history and data export do not return orders of a look-alike email', async () => {
    const lookAlike = await newCustomer(`odmen@${domain}`)
    const history = await request(app).get('/rest/order-history').set(lookAlike.header)
    assert.equal(history.status, 200)
    assert.equal(history.body.data.length, 0)
    const exportRes = await request(app).post('/rest/user/data-export').set(lookAlike.header).send({ format: '1' })
    assert.equal(exportRes.status, 200)
    assert.equal(JSON.parse(exportRes.body.userData).orders.length, 0)
  })

  void it('data export returns only the signed-in user\'s memories, never those of the UserId in the request body', async () => {
    const shopper = await newCustomer(`memory.check@${domain}`)
    const foreignMemory = await MemoryModel.findOne({ where: { UserId: { [Op.ne]: shopper.id } } })
    assert.ok(foreignMemory)
    const res = await invokeHandler(dataExport(), {
      headers: { authorization: 'Bearer ' + shopper.token },
      body: { UserId: foreignMemory.UserId }
    })
    assert.equal(res.status, 200)
    assert.equal(JSON.parse(res.body.userData).memories.length, 0)
  })

  void it('all-orders list stays available to an accountant whose session predates a password change', async () => {
    const accountant = await sessionFor(`accountant@${domain}`)
    const sessionUser = security.authenticatedUsers.get(accountant.token)
    assert.ok(sessionUser)
    sessionUser.data.password = security.hash('previous password')
    const list = await request(app).get('/rest/order-history/orders').set(accountant.header)
    assert.equal(list.status, 200)
  })

  void it('all-orders list and delivery toggle refuse a self-signed accounting token', async () => {
    const forged = security.authorize({ data: { id: 1, email: `admin@${domain}`, role: 'accounting' } })
    const header = { Authorization: 'Bearer ' + forged, 'content-type': 'application/json' }
    const list = await request(app).get('/rest/order-history/orders').set(header)
    assert.equal(list.status, 403)
    const toggle = await request(app).put('/rest/order-history/1/delivery-status').set(header).send({ deliveryStatus: false })
    assert.equal(toggle.status, 403)
  })
})

void describe('CAPTCHAs', () => {
  void it('GET /rest/captcha does not reveal the answer and a solved CAPTCHA works only once', async () => {
    const captchaRes = await request(app).get('/rest/captcha')
    assert.equal(captchaRes.status, 200)
    assert.equal(captchaRes.body.answer, undefined)
    const stored = await CaptchaModel.findOne({ where: { captchaId: captchaRes.body.captchaId } })
    const feedback = { comment: 'Great shop!', rating: 5, captchaId: captchaRes.body.captchaId, captcha: stored?.answer }
    const first = await request(app).post('/api/Feedbacks').set({ 'content-type': 'application/json' }).send(feedback)
    assert.equal(first.status, 201)
    const replay = await request(app).post('/api/Feedbacks').set({ 'content-type': 'application/json' }).send(feedback)
    assert.equal(replay.status, 401)
  })

  void it('GET /rest/image-captcha does not reveal the answer and a solved image CAPTCHA works only once', async () => {
    const shopper = await newCustomer(`captcha.replay@${domain}`)
    await request(app).post('/rest/user/data-export').set(shopper.header).send({ format: '1' })
    const captchaRes = await request(app).get('/rest/image-captcha').set(shopper.header)
    assert.equal(captchaRes.status, 200)
    assert.equal(captchaRes.body.answer, undefined)
    const stored = await ImageCaptchaModel.findOne({ where: { UserId: shopper.id }, order: [['createdAt', 'DESC']] })
    const first = await request(app).post('/rest/user/data-export').set(shopper.header).send({ format: '1', answer: stored?.answer })
    assert.equal(first.status, 200)
    const replay = await request(app).post('/rest/user/data-export').set(shopper.header).send({ format: '1', answer: stored?.answer })
    assert.equal(replay.status, 401)
  })

  void it('repeated data export cannot skip the image CAPTCHA by never requesting one', async () => {
    const shopper = await newCustomer(`captcha.skip@${domain}`)
    const first = await request(app).post('/rest/user/data-export').set(shopper.header).send({ format: '1' })
    assert.equal(first.status, 200)
    const second = await request(app).post('/rest/user/data-export').set(shopper.header).send({ format: '1' })
    assert.equal(second.status, 401)
  })
})

void describe('deluxe membership', () => {
  void it('POST upgrade without a payment method is refused', async () => {
    const shopper = await newCustomer(`free.deluxe@${domain}`)
    const res = await request(app).post('/rest/deluxe-membership').set(shopper.header).send({})
    assert.equal(res.status, 400)
  })

  void it('POST wallet upgrade without a wallet is refused', async () => {
    const shopper = await newCustomer(`no.wallet@${domain}`)
    const res = await request(app).post('/rest/deluxe-membership').set(shopper.header).send({ paymentMode: 'wallet' })
    assert.equal(res.status, 400)
  })

  void it('concurrent wallet upgrades cannot overdraw the wallet', async () => {
    await WalletModel.update({ balance: 50 }, { where: { UserId: jim.id } })
    const send = async () => await request(app).post('/rest/deluxe-membership').set(jim.header).send({ paymentMode: 'wallet' })
    const results = await Promise.all([send(), send(), send()])
    assert.equal(results.filter(r => r.status === 200).length, 1)
    assert.equal(await walletBalance(jim.id), 1)
  })
})
