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
const authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }
const jsonHeader = { 'content-type': 'application/json' }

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

  void it('POST security answer for another user without authentication is forbidden', async () => {
    const userRes = await request(app)
      .post('/api/Users')
      .set(jsonHeader)
      .send({
        email: 'no.answer.yet@te.st',
        password: '12345'
      })
    assert.equal(userRes.status, 201)

    const res = await request(app)
      .post('/api/SecurityAnswers')
      .set(jsonHeader)
      .send({
        UserId: userRes.body.data.id,
        SecurityQuestionId: 1,
        answer: 'planted'
      })
    assert.equal(res.status, 401)

    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email: 'no.answer.yet@te.st',
        answer: 'planted',
        new: 'pwned',
        repeat: 'pwned'
      })
    assert.equal(resetRes.status, 401)
  })
})

void describe('/api/Users registration with security answer', () => {
  void it('POST new user stores the security answer in the same request', async () => {
    const userRes = await request(app)
      .post('/api/Users')
      .set(jsonHeader)
      .send({
        email: 'registered.with.answer@te.st',
        password: '12345',
        passwordRepeat: '12345',
        securityQuestion: { id: 1, question: 'Your eldest siblings middle name?' },
        securityAnswer: 'Horst'
      })
    assert.equal(userRes.status, 201)
    assert.equal(typeof userRes.body.data.id, 'number')
    assert.equal(userRes.body.data.password, undefined)
    assert.equal(userRes.body.data.role, 'customer')

    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email: 'registered.with.answer@te.st',
        answer: 'Horst',
        new: 'newPassword',
        repeat: 'newPassword'
      })
    assert.equal(resetRes.status, 200)
  })

  void it('POST new user with an unknown security question creates no user', async () => {
    const res = await request(app)
      .post('/api/Users')
      .set(jsonHeader)
      .send({
        email: 'unknown.question@te.st',
        password: '12345',
        securityQuestion: { id: 9999 },
        securityAnswer: 'Horst'
      })
    assert.equal(res.status, 400)
    assert.equal(res.body.errors[0].message, 'Invalid security question or answer')

    const retryRes = await request(app)
      .post('/api/Users')
      .set(jsonHeader)
      .send({
        email: 'unknown.question@te.st',
        password: '12345'
      })
    assert.equal(retryRes.status, 201)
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
