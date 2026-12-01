/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { AllHtmlEntities as Entities } from 'html-entities'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express
let authHeader: { Cookie: string }

before(async () => {
  const result = await createTestApp()
  app = result.app
  const { token } = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })
  authHeader = { Cookie: `token=${token}` }
}, { timeout: 60000 })

void describe('/profile', () => {
  void it('GET user profile is forbidden for unauthenticated user', async () => {
    const res = await request(app)
      .get('/profile')

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes(`<h1>${config.get<string>('application.name')} (Express`))
    assert.ok(res.text.includes('Error: Blocked illegal activity'))
  })

  void it('GET user profile of authenticated user', async () => {
    const res = await request(app)
      .get('/profile')
      .set(authHeader)

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('id="email" type="email" name="email" value="jim@juice-sh.op"'))
  })

  void it('POST update username of authenticated user', async () => {
    const res = await request(app)
      .post('/profile')
      .set('Cookie', authHeader.Cookie)
      .field('username', 'Localhorst')
      .redirects(0)

    assert.equal(res.status, 302)
  })

  void it('GET user profile renders template syntax in username as literal text', async () => {
    for (const username of ['#{7*7}', 'a#{7*7}', "#{global.process.mainModule.require('child_process').execSync('id')}", 'Tom & Jerry']) {
      const update = await request(app)
        .post('/profile')
        .set('Cookie', authHeader.Cookie)
        .type('form')
        .send({ username })
        .redirects(0)
      assert.equal(update.status, 302)
      const cookie = update.headers['set-cookie']

      const res = await request(app)
        .get('/profile')
        .set('Cookie', cookie)

      assert.equal(res.status, 200)
      assert.ok(!res.text.includes('uid='))
      const displayName = /text-align: center;">([^<]*)<\/p>/.exec(res.text)?.[1]
      assert.equal(displayName, username.replace(/&/g, '&amp;'))
      const inputValue = /id="username" type="text" name="username" value="([^"]*)"/.exec(res.text)?.[1]
      assert.ok(inputValue !== undefined)
      const resave = await request(app)
        .post('/profile')
        .set('Cookie', cookie)
        .type('form')
        .send({ username: new Entities().decode(inputValue) })
        .redirects(0)
      assert.equal(resave.status, 302)
      const reloaded = await request(app)
        .get('/profile')
        .set('Cookie', resave.headers['set-cookie'])
      assert.equal(/id="username" type="text" name="username" value="([^"]*)"/.exec(reloaded.text)?.[1], inputValue)
    }
  })
})
