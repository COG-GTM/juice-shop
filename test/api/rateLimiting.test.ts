/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import config from 'config'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import { createTestApp } from './helpers/setup'

const jsonHeader = { 'content-type': 'application/json' }
const domain = config.get<string>('application.domain')
const spoofedIp = (i: number) => `10.${Math.floor(i / 256)}.${i % 256}.1`

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('rate limiting', () => {
  void it('POST /rest/user/reset-password ignores spoofed X-Forwarded-For headers', async () => {
    for (let i = 0; i < 100; i++) {
      const res = await request(app)
        .post('/rest/user/reset-password')
        .set({ ...jsonHeader, 'X-Forwarded-For': spoofedIp(i) })
        .send({ email: `morty@${domain}`, answer: `guess${i}`, new: 'x', repeat: 'x' })
      assert.notEqual(res.status, 429, `request ${i + 1} was rate limited`)
    }

    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ ...jsonHeader, 'X-Forwarded-For': spoofedIp(100) })
      .send({ email: `morty@${domain}`, answer: '5N0wb41L', new: 'iBurri3dMySe1fInTheB4ckyard!', repeat: 'iBurri3dMySe1fInTheB4ckyard!' })
    assert.equal(res.status, 429)
  })

  void it('POST /rest/2fa/verify ignores spoofed X-Forwarded-For headers', async () => {
    const tmpToken = security.authorize({ userId: 10, type: 'password_valid_needs_second_factor_token' })
    for (let i = 0; i < 100; i++) {
      const res = await request(app)
        .post('/rest/2fa/verify')
        .set({ ...jsonHeader, 'X-Forwarded-For': spoofedIp(i) })
        .send({ tmpToken, totpToken: String(i).padStart(6, '0') })
      assert.equal(res.status, 401, `request ${i + 1} was not rejected as invalid`)
    }

    const res = await request(app)
      .post('/rest/2fa/verify')
      .set({ ...jsonHeader, 'X-Forwarded-For': spoofedIp(100) })
      .send({ tmpToken, totpToken: '000000' })
    assert.equal(res.status, 429)
  })

  void it('POST /rest/user/login only counts failed attempts and ignores spoofed X-Forwarded-For headers', async () => {
    for (let i = 0; i < 110; i++) {
      const res = await request(app)
        .post('/rest/user/login')
        .set(jsonHeader)
        .send({ email: `jim@${domain}`, password: 'ncc-1701' })
      assert.equal(res.status, 200, `successful login ${i + 1} was rejected`)
    }

    for (let i = 0; i < 100; i++) {
      const res = await request(app)
        .post('/rest/user/login')
        .set({ ...jsonHeader, 'X-Forwarded-For': spoofedIp(i) })
        .send({ email: `bender@${domain}`, password: `guess${i}` })
      assert.equal(res.status, 401, `request ${i + 1} was not rejected as invalid`)
    }

    const res = await request(app)
      .post('/rest/user/login')
      .set({ ...jsonHeader, 'X-Forwarded-For': spoofedIp(100) })
      .send({ email: `bender@${domain}`, password: 'OhG0dPlease1nsertLiquor!' })
    assert.equal(res.status, 429)
  })

  void describe('with distinct client IPs behind a trusted proxy', () => {
    const clientIp = (net: number, i: number) => `${net}.0.${Math.floor(i / 256)}.${i % 256}`
    const post = async (path: string, ip: string, body: object) => await request(app).post(path).set({ ...jsonHeader, 'X-Forwarded-For': ip }).send(body)

    before(() => { app.set('trust proxy', true) })

    void it('POST /rest/user/reset-password limits failures per account across IPs', async () => {
      for (let i = 0; i < 100; i++) {
        const res = await post('/rest/user/reset-password', clientIp(20, i), { email: `jim@${domain}`, answer: `guess${i}`, new: 'x', repeat: 'x' })
        assert.equal(res.status, 401, `request ${i + 1} was not rejected as invalid`)
      }
      const res = await post('/rest/user/reset-password', clientIp(20, 100), { email: `jim@${domain}`, answer: 'Samuel', new: 'x', repeat: 'x' })
      assert.equal(res.status, 429)
    })

    void it('POST /rest/user/reset-password limits requests per IP across accounts', async () => {
      for (let i = 0; i < 100; i++) {
        const res = await post('/rest/user/reset-password', '21.0.0.1', { email: `nobody${i}@${domain}`, answer: 'x', new: 'x', repeat: 'x' })
        assert.notEqual(res.status, 429, `request ${i + 1} was rate limited`)
      }
      const res = await post('/rest/user/reset-password', '21.0.0.1', { email: `nobody100@${domain}`, answer: 'x', new: 'x', repeat: 'x' })
      assert.equal(res.status, 429)
    })

    void it('POST /rest/2fa/verify limits failures per account across IPs', async () => {
      const tmpToken = security.authorize({ userId: 1, type: 'password_valid_needs_second_factor_token' })
      for (let i = 0; i < 100; i++) {
        const res = await post('/rest/2fa/verify', clientIp(22, i), { tmpToken, totpToken: '000000' })
        assert.notEqual(res.status, 429, `request ${i + 1} was rate limited`)
      }
      const res = await post('/rest/2fa/verify', clientIp(22, 100), { tmpToken, totpToken: '000000' })
      assert.equal(res.status, 429)
    })

    void it('POST /rest/user/login limits failures per account across IPs', async () => {
      for (let i = 0; i < 100; i++) {
        const res = await post('/rest/user/login', clientIp(23, i), { email: `amy@${domain}`, password: `guess${i}` })
        assert.equal(res.status, 401, `request ${i + 1} was not rejected as invalid`)
      }
      const res = await post('/rest/user/login', clientIp(23, 100), { email: `amy@${domain}`, password: 'K1f.....................' })
      assert.equal(res.status, 429)
    })

    void it('POST /rest/user/login limits failures per IP across accounts', async () => {
      for (let i = 0; i < 100; i++) {
        const res = await post('/rest/user/login', '24.0.0.1', { email: `nobody${i}@${domain}`, password: 'x' })
        assert.equal(res.status, 401, `request ${i + 1} was not rejected as invalid`)
      }
      const res = await post('/rest/user/login', '24.0.0.1', { email: `jim@${domain}`, password: 'ncc-1701' })
      assert.equal(res.status, 429)
    })
  })
})
