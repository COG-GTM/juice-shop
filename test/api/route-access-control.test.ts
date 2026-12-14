/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import fs from 'node:fs'
import path from 'node:path'
import { createTestApp } from './helpers/setup'
import { loginSeeded } from './helpers/auth'
import { challenges } from '../../data/datacache'
import * as security from '../../lib/insecurity'
import * as utils from '../../lib/utils'
import crypto from 'node:crypto'

let app: Express
const newUserPassword = crypto.randomUUID()
const domain = config.get<string>('application.domain')
const jsonHeader = { 'content-type': 'application/json' }
const auth = (token: string) => ({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
let admin: { token: string, bid: number }
let jim: { token: string, bid: number }
let bender: { token: string, bid: number }
let accountant: { token: string, bid: number }

before(async () => {
  const result = await createTestApp()
  app = result.app
  admin = await loginSeeded(app, `admin@${domain}`)
  jim = await loginSeeded(app, `jim@${domain}`)
  bender = await loginSeeded(app, `bender@${domain}`)
  accountant = await loginSeeded(app, `accountant@${domain}`)
}, { timeout: 60000 })

void describe('sensitive folders', () => {
  void it('does not list the /ftp folder', async () => {
    const res = await request(app).get('/ftp')
    assert.ok(!res.text.includes('listing directory'))
  })

  void it('does not serve internal documents from /ftp', async () => {
    const res = await request(app).get('/ftp/acquisitions.md')
    assert.equal(res.status, 403)
  })

  void it('still serves the public legal notice from /ftp', async () => {
    const res = await request(app).get('/ftp/legal.md')
    assert.equal(res.status, 200)
  })

  void it('serves an order confirmation only to the customer who placed the order', async () => {
    const order = await request(app).post(`/rest/basket/${jim.bid}/checkout`).set(auth(jim.token))
    assert.equal(order.status, 200)
    const file = `/ftp/order_${order.body.orderConfirmation}.pdf`
    const anonymous = await request(app).get(file)
    assert.equal(anonymous.status, 403)
    const otherCustomer = await request(app).get(file).set(auth(bender.token))
    assert.equal(otherCustomer.status, 403)
    const owner = await request(app).get(file).set(auth(jim.token))
    assert.equal(owner.status, 200)
  })

  void it('rejects an encoded null byte in /ftp file names', async () => {
    const res = await request(app).get('/ftp/package.json.bak%2500.md')
    assert.equal(res.status, 403)
  })

  void it('does not list or serve /encryptionkeys anonymously', async () => {
    const listing = await request(app).get('/encryptionkeys')
    assert.ok(!listing.text.includes('listing directory'))
    const key = await request(app).get('/encryptionkeys/premium.key')
    assert.equal(key.status, 401)
  })

  void it('does not serve /encryptionkeys to customers', async () => {
    const res = await request(app).get('/encryptionkeys/premium.key').set(auth(jim.token))
    assert.equal(res.status, 403)
  })

  void it('rejects backslash and rooted file names in the key, log and quarantine handlers', async () => {
    for (const url of ['/encryptionkeys/%5Cetc%5Cpasswd', '/support/logs/%5Cetc%5Cpasswd', '/ftp/quarantine/%5Cetc%5Cpasswd', '/encryptionkeys/C%3A%5Cwin.ini']) {
      const res = await request(app).get(url).set(auth(admin.token))
      assert.equal(res.status, 403, url)
    }
  })

  void it('does not list or serve access logs anonymously', async () => {
    const listing = await request(app).get('/support/logs')
    assert.ok(!listing.text.includes('listing directory'))
    const log = await request(app).get('/support/logs/access.log.' + utils.toISO8601(new Date()))
    assert.equal(log.status, 401)
    assert.equal(challenges.accessLogDisclosureChallenge.solved, false)
  })

  void it('rejects the Swagger documentation for anonymous visitors', async () => {
    const res = await request(app).get('/api-docs/')
    assert.equal(res.status, 401)
  })

  void it('rejects the metrics endpoint for anonymous visitors and customers', async () => {
    assert.equal((await request(app).get('/metrics')).status, 401)
    assert.equal((await request(app).get('/metrics').set(auth(jim.token))).status, 403)
    assert.equal((await request(app).get('/metrics').set(auth(admin.token))).status, 200)
    assert.equal((await request(app).get('/metrics').set('Cookie', 'token=' + admin.token)).status, 200)
  })

  void it('only skips the CSP header on the server-rendered pages themselves', async () => {
    assert.ok((await request(app).get('/promotionfoo')).headers['content-security-policy'])
    assert.equal((await request(app).get('/promotion')).headers['content-security-policy'], undefined)
  })

  void it('does not serve premium content without a deluxe membership', async () => {
    const paywall = await request(app).get('/this/page/is/hidden/behind/an/incredibly/high/paywall/that/could/only/be/unlocked/by/sending/1btc/to/us')
    assert.equal(paywall.status, 403)
    const direct = await request(app).get('/assets/private/JuiceShop_Wallpaper_1920x1080_VR.jpg')
    assert.equal(direct.status, 403)
    const encoded = await request(app).get('/assets/private/JuiceShop%5FWallpaper_1920x1080_VR.jpg')
    assert.equal(encoded.status, 403)
    const encodedFolder = await request(app).get('/assets/%70rivate/JuiceShop_Wallpaper_1920x1080_VR.jpg')
    assert.equal(encodedFolder.status, 403)
  })
})

void describe('uploads', () => {
  void it('rejects anonymous complaint file uploads', async () => {
    const res = await request(app)
      .post('/file-upload')
      .attach('file', Buffer.from('%PDF-1.4'), 'complaint.pdf')
    assert.equal(res.status, 401)
  })

  void it('does not store an anonymous photo upload', async () => {
    const uploads = path.resolve('frontend/dist/frontend/assets/public/images/uploads/')
    const before = fs.existsSync(uploads) ? fs.readdirSync(uploads).length : 0
    const res = await request(app)
      .post('/rest/memories')
      .field('caption', 'anonymous')
      .attach('image', Buffer.from('not really a png'), { filename: 'regression-anon.png', contentType: 'image/png' })
    assert.equal(res.status, 401)
    const after = fs.existsSync(uploads) ? fs.readdirSync(uploads).length : 0
    assert.equal(after, before)
  })
})

void describe('data exposure', () => {
  void it('does not expose user records on the photo wall', async () => {
    const res = await request(app).get('/rest/memories')
    assert.equal(res.status, 200)
    for (const memory of res.body.data) {
      if (memory.User) {
        assert.deepEqual(Object.keys(memory.User).sort(), ['id', 'username'])
      }
    }
  })

  void it('does not expose security answers in the public configuration', async () => {
    const res = await request(app).get('/rest/admin/application-configuration')
    assert.equal(res.status, 200)
    assert.ok(!JSON.stringify(res.body).includes('SecurityAnswer'))
    assert.equal(res.body.config.memories, undefined)
    assert.equal(res.body.config.server, undefined)
    assert.ok(res.body.config.application.name)
  })

  void it('restricts the user list and authentication details to admins', async () => {
    assert.equal((await request(app).get('/api/Users').set(auth(jim.token))).status, 403)
    assert.equal((await request(app).get('/rest/user/authentication-details').set(auth(jim.token))).status, 403)
    assert.equal((await request(app).get('/api/Users/1').set(auth(jim.token))).status, 403)
    assert.equal((await request(app).get('/api/Users').set(auth(admin.token))).status, 200)
  })

  void it('enforces the admin role on every server route behind the admin panel', async () => {
    const adminPanelRoutes = [
      () => request(app).get('/api/Users'),
      () => request(app).get('/rest/user/authentication-details'),
      () => request(app).delete('/api/Feedbacks/2')
    ]
    for (const route of adminPanelRoutes) {
      assert.equal((await route()).status, 401)
      assert.equal((await route().set(auth(jim.token))).status, 403)
      assert.equal((await route().set(auth(accountant.token))).status, 403)
    }
    assert.equal((await request(app).get('/rest/user/authentication-details').set(auth(admin.token))).status, 200)
    assert.equal((await request(app).delete('/api/Feedbacks/2').set(auth(admin.token))).status, 200)
  })

  void it('ignores filters on hidden user columns', async () => {
    const all = await request(app).get('/api/Users').set(auth(admin.token))
    const filtered = await request(app).get('/api/Users').query({ password: security.hash('admin123') }).set(auth(admin.token))
    assert.equal(filtered.status, 200)
    assert.equal(filtered.body.data.length, all.body.data.length)
  })

  void it('restricts listing complaints to admins', async () => {
    const res = await request(app).get('/api/Complaints').set(auth(jim.token))
    assert.equal(res.status, 403)
  })

  void it('requires login to read a recycling request and returns only the caller\'s own', async () => {
    assert.equal((await request(app).get('/api/Recycles/1')).status, 401)
    const all = await request(app).get('/api/Recycles/[1,2,3,4,5,6,7,8]').set(auth(jim.token))
    assert.notEqual(all.status, 200)
  })
})

void describe('ownership and privileges', () => {
  void it('rejects reading another customer\'s basket', async () => {
    const res = await request(app).get(`/rest/basket/${bender.bid}`).set(auth(jim.token))
    assert.equal(res.status, 403)
  })

  void it('rejects listing all basket items for customers', async () => {
    const res = await request(app).get('/api/BasketItems').set(auth(jim.token))
    assert.equal(res.status, 403)
  })

  void it('rejects adding items to another customer\'s basket', async () => {
    const res = await request(app).post('/api/BasketItems').set(auth(jim.token)).send({ BasketId: bender.bid, ProductId: 1, quantity: 1 })
    assert.equal(res.status, 403)
  })

  void it('rejects changing another customer\'s basket item', async () => {
    const own = await request(app).get(`/rest/basket/${bender.bid}`).set(auth(bender.token))
    const itemId = own.body.data.Products[0].BasketItem.id
    const res = await request(app).put(`/api/BasketItems/${itemId}`).set(auth(jim.token)).send({ quantity: 2 })
    assert.equal(res.status, 403)
  })

  void it('rejects updating another customer\'s address', async () => {
    const benderAddresses = await request(app).get('/api/Addresss').set(auth(bender.token))
    const address = benderAddresses.body.data[0]
    const res = await request(app).put(`/api/Addresss/${address.id}`).set(auth(jim.token)).send({ city: 'Takeover' })
    assert.equal(res.status, 400)
    const after = await request(app).get(`/api/Addresss/${address.id}`).set(auth(bender.token))
    assert.equal(after.body.data.city, address.city)
  })

  void it('rejects deleting feedback for customers', async () => {
    const res = await request(app).delete('/api/Feedbacks/1').set(auth(jim.token))
    assert.equal(res.status, 403)
  })

  void it('stores anonymous feedback without the user id from the request body', async () => {
    const captcha = await request(app).get('/rest/captcha')
    const res = await request(app).post('/api/Feedbacks').set(jsonHeader)
      .send({ comment: 'regression', rating: 3, UserId: 2, captchaId: captcha.body.captchaId, captcha: captcha.body.answer })
    assert.equal(res.status, 201)
    assert.equal(res.body.data.UserId, null)
  })

  void it('stores a complaint under the caller instead of the user id from the request body', async () => {
    const res = await request(app).post('/api/Complaints').set(auth(bender.token)).send({ UserId: 2, message: 'regression' })
    assert.equal(res.status, 201)
    assert.notEqual(res.body.data.UserId, 2)
  })

  void it('registers new users as customers whatever role they ask for', async () => {
    const res = await request(app).post('/api/Users').set(jsonHeader)
      .send({ email: `${crypto.randomUUID()}@example.test`, password: newUserPassword, passwordRepeat: newUserPassword, role: 'admin' })
    assert.equal(res.status, 201)
    assert.equal(res.body.data.role, 'customer')
  })

  void it('rejects planting a security answer for an existing account without one', async () => {
    const users = await request(app).get('/api/Users').query({ email: `john@${domain}` }).set(auth(admin.token))
    const john = users.body.data[0]
    const res = await request(app).post('/api/SecurityAnswers').set(jsonHeader)
      .send({ UserId: john.id, answer: 'planted', SecurityQuestionId: 1 })
    assert.equal(res.status, 403)
  })

  void it('still lets a newly registered user set a security answer', async () => {
    const user = await request(app).post('/api/Users').set(jsonHeader)
      .send({ email: `${crypto.randomUUID()}@example.test`, password: newUserPassword, passwordRepeat: newUserPassword })
    const res = await request(app).post('/api/SecurityAnswers').set(jsonHeader)
      .send({ UserId: user.body.data.id, answer: 'regression', SecurityQuestionId: 1 })
    assert.equal(res.status, 201)
  })

  void it('rejects product changes by customers', async () => {
    const res = await request(app).put('/api/Products/1').set(auth(jim.token)).send({ description: 'tampered' })
    assert.equal(res.status, 403)
  })

  void it('lets accounting users change product prices', async () => {
    const res = await request(app).put('/api/Products/1').set(auth(accountant.token)).send({ price: 1.99 })
    assert.equal(res.status, 200)
  })

  void it('does not let accounting users change product descriptions', async () => {
    const res = await request(app).put('/api/Products/1').set(auth(accountant.token)).send({ price: 1.99, description: 'regression' })
    assert.equal(res.status, 403)
  })

  void it('lets a newly registered user retry a failed security answer', async () => {
    const user = await request(app).post('/api/Users').set(jsonHeader)
      .send({ email: `${crypto.randomUUID()}@example.test`, password: newUserPassword, passwordRepeat: newUserPassword })
    const failed = await request(app).post('/api/SecurityAnswers').set(jsonHeader)
      .send({ UserId: user.body.data.id, answer: { invalid: true }, SecurityQuestionId: 1 })
    assert.ok(failed.status >= 400, String(failed.status))
    const retry = await request(app).post('/api/SecurityAnswers').set(jsonHeader)
      .send({ UserId: user.body.data.id, answer: 'regression', SecurityQuestionId: 1 })
    assert.equal(retry.status, 201)
  })

  void it('rejects basket items smuggling a JSON-escaped second BasketId', async () => {
    const res = await request(app).post('/api/BasketItems').set(auth(jim.token))
      .send(`{"ProductId": 2, "BasketId": "${jim.bid}", "quantity": 1, "x": {"Basket\\u0049d": "${admin.bid}"}}`)
    assert.equal(res.status, 403)
  })

  void it('only allows unlocking a hint, not changing its text', async () => {
    const res = await request(app).put('/api/Hints/1').set(jsonHeader).send({ text: 'defaced' })
    assert.equal(res.status, 400)
    const unlock = await request(app).put('/api/Hints/1').set(jsonHeader).send({ unlocked: true, text: 'defaced' })
    assert.equal(unlock.status, 200)
    assert.notEqual(unlock.body.data.text, 'defaced')
  })

  void it('rejects PATCH on generated API records', async () => {
    const res = await request(app).patch('/api/Users/1').set(jsonHeader).send({ email: `${crypto.randomUUID()}@example.test` })
    assert.equal(res.status, 401)
  })

  void it('lets accounting users update quantities', async () => {
    const res = await request(app).put('/api/Quantitys/1').set(auth(accountant.token)).send({ quantity: 100 })
    assert.equal(res.status, 200)
  })

  void it('does not add attacker-written product names to the translation catalog', async () => {
    const name = 'regression-product-' + Date.now()
    const created = await request(app).post('/api/Products').set(auth(jim.token)).send({ name, description: name, price: 1 })
    assert.equal(created.status, 201)
    await request(app).get('/api/Products')
    assert.ok(!fs.readFileSync(path.resolve('i18n/en.json'), 'utf8').includes(name))
  })
})

void describe('browser protections', () => {
  void it('does not allow cross-origin reads from other websites', async () => {
    const res = await request(app).get('/rest/languages').set('Origin', 'https://attacker.example')
    assert.equal(res.headers['access-control-allow-origin'], undefined)
  })

  void it('rejects cross-site state-changing requests', async () => {
    const res = await request(app).post('/api/Feedbacks').set(jsonHeader).set('Origin', 'https://attacker.example').send({ comment: 'csrf', rating: 1 })
    assert.equal(res.status, 403)
  })

  void it('sends a Content-Security-Policy and XSS protection headers', async () => {
    const res = await request(app).get('/rest/admin/application-version')
    assert.ok(res.headers['content-security-policy']?.includes("default-src 'self'"))
    assert.equal(res.headers['x-xss-protection'], '0')
  })

  void it('does not sign cookies with a secret from the source code', () => {
    const layer = (app as any)._router.stack.find((layer: any) => layer.name === 'cookieParser')
    const req: any = { headers: {} }
    layer.handle(req, {}, () => {})
    assert.ok(req.secret)
    assert.notEqual(req.secret, 'kekse')
  })
})

void describe('rate limiting', () => {
  void it('limits password reset attempts even when X-Forwarded-For changes', async () => {
    let limited = false
    for (let i = 0; i < 101 && !limited; i++) {
      const res = await request(app).post('/rest/user/reset-password').set(jsonHeader).set('X-Forwarded-For', `10.0.${Math.floor(i / 250)}.${i % 250}`)
        .send({ email: `jim@${domain}`, answer: 'wrong', new: 'x', repeat: 'x' })
      limited = res.status === 429
    }
    assert.ok(limited)
  })

  void it('limits login attempts', async () => {
    let limited = false
    for (let i = 0; i < 101 && !limited; i++) {
      const res = await request(app).post('/rest/user/login').set(jsonHeader).send({ email: `jim@${domain}`, password: crypto.randomUUID() })
      limited = res.status === 429
    }
    assert.ok(limited)
  })

  void it('limits requests to file-serving routes', async () => {
    let limited = false
    for (let i = 0; i < 101 && !limited; i++) {
      const res = await request(app).get('/the/devs/are/so/funny/they/hid/an/easter/egg/within/the/easter/egg')
      limited = res.status === 429
    }
    assert.ok(limited)
  })
})

void describe('directory listing links', () => {
  void it('keeps breadcrumb links pointing at their own folders', async () => {
    const res = await request(app).get('/.well-known/csaf/2017')
    assert.equal(res.status, 200)
    const targets = [...res.text.matchAll(/href="([^"]+)"/g)].map((m) => new URL(m[1], 'http://shop/.well-known/csaf/2017').pathname)
    assert.ok(targets.includes('/.well-known/'), targets.join(' '))
    assert.ok(targets.includes('/.well-known/csaf/'), targets.join(' '))
  })
})
