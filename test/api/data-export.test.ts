/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import path from 'node:path'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/user/data-export', () => {
  void it('Export data without use of CAPTCHA', async () => {
    const { token } = await login(app, { email: 'bjoern.kimminich@gmail.com', password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ format: '1' })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, 'bkimminich')
    assert.equal(parsedData.email, 'bjoern.kimminich@gmail.com')
  })

  void it('Export data when CAPTCHA requested need right answer', async () => {
    const { token } = await login(app, { email: 'bjoern.kimminich@gmail.com', password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(authHeader)

    assert.equal(captchaRes.status, 200)
    assert.ok(captchaRes.headers['content-type']?.includes('application/json'))

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ answer: 'AAAAAA', format: 1 })

    assert.equal(res.status, 401)
    assert.ok(res.text.includes('Wrong answer to CAPTCHA. Please try again.'))
  })

  void it('Export data using right answer to CAPTCHA', async () => {
    const { token } = await login(app, { email: 'bjoern.kimminich@gmail.com', password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(authHeader)

    assert.equal(captchaRes.status, 200)
    assert.ok(captchaRes.headers['content-type']?.includes('application/json'))

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ answer: captchaRes.body.answer, format: 1 })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, 'bkimminich')
    assert.equal(parsedData.email, 'bjoern.kimminich@gmail.com')
  })

  void it('Export data including orders without use of CAPTCHA', async () => {
    const { token } = await login(app, { email: 'amy@' + config.get<string>('application.domain'), password: 'K1f.....................' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    await request(app)
      .post('/rest/basket/4/checkout')
      .set(authHeader)

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ format: '1' })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, '')
    assert.equal(parsedData.email, 'amy@' + config.get<string>('application.domain'))
    assert.equal(parsedData.orders[0].totalPrice, 9.98)
    assert.equal(parsedData.orders[0].bonus, 0)
    assert.equal(parsedData.orders[0].products[0].quantity, 2)
    assert.equal(parsedData.orders[0].products[0].name, 'Raspberry Juice (1000ml)')
    assert.equal(parsedData.orders[0].products[0].price, 4.99)
    assert.equal(parsedData.orders[0].products[0].total, 9.98)
    assert.equal(parsedData.orders[0].products[0].bonus, 0)
  })

  void it('Export data including reviews without use of CAPTCHA', async () => {
    const { token } = await login(app, { email: 'jim@' + config.get<string>('application.domain'), password: 'ncc-1701' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ format: '1' })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, '')
    assert.equal(parsedData.email, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.reviews[0].message, 'Looks so much better on my uniform than the boring Starfleet symbol.')
    assert.equal(parsedData.reviews[0].author, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.reviews[0].productId, 20)
    assert.equal(parsedData.reviews[0].likesCount, 0)
    assert.equal(parsedData.reviews[0].likedBy[0], undefined)
    assert.equal(parsedData.reviews[1].message, 'Fresh out of a replicator.')
    assert.equal(parsedData.reviews[1].author, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.reviews[1].productId, 22)
    assert.equal(parsedData.reviews[1].likesCount, 0)
    assert.equal(parsedData.reviews[1].likedBy[0], undefined)
  })

  void it('Export data including memories without use of CAPTCHA', async () => {
    const { token } = await login(app, { email: 'jim@' + config.get<string>('application.domain'), password: 'ncc-1701' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    await request(app)
      .post('/rest/memories')
      .set('Authorization', 'Bearer ' + token)
      .attach('image', file, 'Valid Image')
      .field('caption', 'Valid Image')

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ format: '1' })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, '')
    assert.equal(parsedData.email, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.memories[0].caption, 'Valid Image')
    assert.ok(parsedData.memories[0].imageUrl.includes('assets/public/images/uploads/valid-image'))
  })

  void it('Export data including orders with use of CAPTCHA', async () => {
    const { token } = await login(app, { email: 'amy@' + config.get<string>('application.domain'), password: 'K1f.....................' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    await request(app)
      .post('/rest/basket/4/checkout')
      .set(authHeader)

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(authHeader)

    assert.equal(captchaRes.status, 200)
    assert.ok(captchaRes.headers['content-type']?.includes('application/json'))

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ answer: captchaRes.body.answer, format: 1 })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, '')
    assert.equal(parsedData.email, 'amy@' + config.get<string>('application.domain'))
    assert.equal(parsedData.orders[0].totalPrice, 9.98)
    assert.equal(parsedData.orders[0].bonus, 0)
    assert.equal(parsedData.orders[0].products[0].quantity, 2)
    assert.equal(parsedData.orders[0].products[0].name, 'Raspberry Juice (1000ml)')
    assert.equal(parsedData.orders[0].products[0].price, 4.99)
    assert.equal(parsedData.orders[0].products[0].total, 9.98)
    assert.equal(parsedData.orders[0].products[0].bonus, 0)
  })

  void it('Export data including reviews with use of CAPTCHA', async () => {
    const { token } = await login(app, { email: 'jim@' + config.get<string>('application.domain'), password: 'ncc-1701' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(authHeader)

    assert.equal(captchaRes.status, 200)
    assert.ok(captchaRes.headers['content-type']?.includes('application/json'))

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ answer: captchaRes.body.answer, format: 1 })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, '')
    assert.equal(parsedData.email, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.reviews[0].message, 'Looks so much better on my uniform than the boring Starfleet symbol.')
    assert.equal(parsedData.reviews[0].author, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.reviews[0].productId, 20)
    assert.equal(parsedData.reviews[0].likesCount, 0)
    assert.equal(parsedData.reviews[0].likedBy[0], undefined)
    assert.equal(parsedData.reviews[1].message, 'Fresh out of a replicator.')
    assert.equal(parsedData.reviews[1].author, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.reviews[1].productId, 22)
    assert.equal(parsedData.reviews[1].likesCount, 0)
    assert.equal(parsedData.reviews[1].likedBy[0], undefined)
  })

  void it('Export data including memories with use of CAPTCHA', async () => {
    const { token } = await login(app, { email: 'jim@' + config.get<string>('application.domain'), password: 'ncc-1701' })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    await request(app)
      .post('/rest/memories')
      .set('Authorization', 'Bearer ' + token)
      .attach('image', file, 'Valid Image')
      .field('caption', 'Valid Image')

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(authHeader)

    assert.equal(captchaRes.status, 200)
    assert.ok(captchaRes.headers['content-type']?.includes('application/json'))

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader)
      .send({ answer: captchaRes.body.answer, format: 1 })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.confirmation, 'Your data export will open in a new Browser window.')
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.username, '')
    assert.equal(parsedData.email, 'jim@' + config.get<string>('application.domain'))
    assert.equal(parsedData.memories[0].caption, 'Valid Image')
    assert.ok(parsedData.memories[0].imageUrl.includes('assets/public/images/uploads/valid-image'))
  })

  void it('Export data does not include orders of a user with a vowel-colliding email', async () => {
    const email = 'edmin@' + config.get<string>('application.domain')
    const password = randomUUID()
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .post('/rest/user/data-export')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ format: '1' })

    assert.equal(res.status, 200)
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.email, email)
    assert.deepEqual(parsedData.orders, [])
  })

  void it('Export data of a vowel look-alike account does not include a new order placed by the original account', async () => {
    const suffix = randomUUID().replace(/[aeiou-]/gi, '')
    const victimEmail = `bob${suffix}@acme.test`
    const attackerEmail = `bab${suffix}@acme.test`
    assert.equal(victimEmail.replace(/[aeiou]/gi, '*'), attackerEmail.replace(/[aeiou]/gi, '*'))

    const victimPassword = randomUUID()
    await register(app, { email: victimEmail, password: victimPassword })
    const victim = await login(app, { email: victimEmail, password: victimPassword })
    const victimHeader = { Authorization: 'Bearer ' + victim.token, 'content-type': 'application/json' }

    const itemRes = await request(app)
      .post('/api/BasketItems')
      .set(victimHeader)
      .send({ BasketId: victim.bid, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)

    const checkoutRes = await request(app)
      .post(`/rest/basket/${victim.bid}/checkout`)
      .set(victimHeader)
    assert.equal(checkoutRes.status, 200)
    const orderId = checkoutRes.body.orderConfirmation

    const victimExport = await request(app)
      .post('/rest/user/data-export')
      .set(victimHeader)
      .send({ format: '1' })
    assert.equal(victimExport.status, 200)
    assert.deepEqual(JSON.parse(victimExport.body.userData).orders.map((o: { orderId: string }) => o.orderId), [orderId])

    const attackerPassword = randomUUID()
    await register(app, { email: attackerEmail, password: attackerPassword })
    const attacker = await login(app, { email: attackerEmail, password: attackerPassword })

    const res = await request(app)
      .post('/rest/user/data-export')
      .set({ Authorization: 'Bearer ' + attacker.token, 'content-type': 'application/json' })
      .send({ format: '1' })

    assert.equal(res.status, 200)
    const parsedData = JSON.parse(res.body.userData)
    assert.equal(parsedData.email, attackerEmail)
    assert.deepEqual(parsedData.orders, [])
  })
})
