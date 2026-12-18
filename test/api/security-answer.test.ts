/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'

let app: Express
const jsonHeader = { 'content-type': 'application/json' }
const authHeader = { Authorization: `Bearer ${security.authorize()}`, ...jsonHeader }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/api/SecurityAnswers', () => {
  void it('GET all security answers is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .get('/api/SecurityAnswers')
      .set(authHeader)

    assert.equal(res.status, 401)
  })

  void it('POST new security answer is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .post('/api/SecurityAnswers')
      .set(authHeader)
      .send({
        UserId: 1,
        SecurityQuestionId: 1,
        answer: 'Horst'
      })

    assert.equal(res.status, 401)
  })

  void it('POST security answer for another user without an answer is rejected and cannot be used for password reset', async () => {
    const userRes = await request(app)
      .post('/api/Users')
      .set(jsonHeader)
      .send({
        email: 'victim.without.answer@te.st',
        password: 'victimPassw0rd'
      })

    assert.equal(userRes.status, 201)

    const plantRes = await request(app)
      .post('/api/SecurityAnswers')
      .set(jsonHeader)
      .send({
        UserId: userRes.body.data.id,
        SecurityQuestionId: 1,
        answer: 'planted'
      })

    assert.equal(plantRes.status, 401)

    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email: 'victim.without.answer@te.st',
        answer: 'planted',
        new: 'attackerPassw0rd',
        repeat: 'attackerPassw0rd'
      })

    assert.equal(resetRes.status, 401)
  })

  void it('POST user registration stores the submitted security answer server-side', async () => {
    const userRes = await request(app)
      .post('/api/Users')
      .set(jsonHeader)
      .send({
        email: 'registered.with.answer@te.st',
        password: 'userPassw0rd',
        passwordRepeat: 'userPassw0rd',
        securityQuestion: { id: 1 },
        securityAnswer: 'Horst'
      })

    assert.equal(userRes.status, 201)

    const wrongRes = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email: 'registered.with.answer@te.st',
        answer: 'not Horst',
        new: 'newPassw0rd',
        repeat: 'newPassw0rd'
      })

    assert.equal(wrongRes.status, 401)

    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email: 'registered.with.answer@te.st',
        answer: 'Horst',
        new: 'newPassw0rd',
        repeat: 'newPassw0rd'
      })

    assert.equal(resetRes.status, 200)
  })
})

void describe('/api/SecurityAnswers/:id', () => {
  void it('GET existing security answer by id is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .get('/api/SecurityAnswers/1')
      .set(authHeader)

    assert.equal(res.status, 401)
  })

  void it('PUT update existing security answer is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .put('/api/SecurityAnswers/1')
      .set(authHeader)
      .send({
        answer: 'Blurp'
      })

    assert.equal(res.status, 401)
  })

  void it('DELETE existing security answer is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .delete('/api/SecurityAnswers/1')
      .set(authHeader)

    assert.equal(res.status, 401)
  })
})
