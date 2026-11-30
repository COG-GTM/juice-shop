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
import config from 'config'

let app: Express
const authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }
const base64url = (part: object) => Buffer.from(JSON.stringify(part)).toString('base64url')
const unsignedTokenHeader = { Authorization: `Bearer ${base64url({ typ: 'JWT', alg: 'none' })}.${base64url({ data: { id: 1 } })}.`, 'content-type': 'application/json' }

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

  void it('POST new security answer is forbidden via public API without authentication', async () => {
    const res = await request(app)
      .post('/api/SecurityAnswers')
      .set({ 'content-type': 'application/json' })
      .send({
        UserId: 1,
        SecurityQuestionId: 1,
        answer: 'Horst'
      })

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

  void it('GET and POST security answers are forbidden with an unsigned token', async () => {
    const getRes = await request(app)
      .get('/api/SecurityAnswers')
      .set(unsignedTokenHeader)
    assert.equal(getRes.status, 401)

    const postRes = await request(app)
      .post('/api/SecurityAnswers')
      .set(unsignedTokenHeader)
      .send({ UserId: 1, SecurityQuestionId: 1, answer: 'Horst' })
    assert.equal(postRes.status, 401)
  })

  void it('POST security answer cannot be set for an account without one to hijack its password reset', async () => {
    const email = 'no.answer@' + config.get<string>('application.domain')
    const userRes = await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({ email, password: '12345' })
    assert.equal(userRes.status, 201)

    const answerRes = await request(app)
      .post('/api/SecurityAnswers')
      .set({ 'content-type': 'application/json' })
      .send({ UserId: userRes.body.data.id, SecurityQuestionId: 1, answer: 'x' })
    assert.equal(answerRes.status, 401)

    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({ email, answer: 'x', new: 'hijacked', repeat: 'hijacked' })
    assert.equal(resetRes.status, 401)
  })

  void it('POST user registration stores the security answer for the new user', async () => {
    const email = 'new.user@' + config.get<string>('application.domain')
    const userRes = await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({
        email,
        password: '12345',
        passwordRepeat: '12345',
        securityQuestion: { id: 1, question: 'Your eldest siblings middle name?' },
        securityAnswer: 'Horst'
      })
    assert.equal(userRes.status, 201)

    const wrongRes = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({ email, answer: 'Blurp', new: '54321', repeat: '54321' })
    assert.equal(wrongRes.status, 401)

    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({ email, answer: 'Horst', new: '54321', repeat: '54321' })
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

  void it('GET existing security answer by id is forbidden with an unsigned token', async () => {
    const res = await request(app)
      .get('/api/SecurityAnswers/1')
      .set(unsignedTokenHeader)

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
