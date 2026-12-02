/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { HintModel } from '../../models/hint'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/api/Hints', () => {
  void it('GET all hints', async () => {
    const res = await request(app)
      .get('/api/Hints')
    assert.equal(res.status, 200)
    assert.ok(Array.isArray(res.body.data))
  })

  void it('POST new hint is forbidden via public API', async () => {
    const res = await request(app)
      .post('/api/Hints')
      .send({ ChallengeId: 1, text: 'Injected', order: 1, unlocked: true })
    assert.equal(res.status, 401)
  })
})

void describe('/api/Hints/:id', () => {
  void it('PUT unlocks an existing hint', async () => {
    const hint = await HintModel.create({ ChallengeId: 1, text: 'Original hint', order: 99, unlocked: false })
    const res = await request(app)
      .put(`/api/Hints/${hint.id}`)
      .send({ unlocked: true })
    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
    assert.equal(res.body.data.unlocked, true)
    assert.equal(res.body.data.id, hint.id)
  })

  void it('PUT ignores all attributes other than unlocked', async () => {
    const hint = await HintModel.create({ ChallengeId: 1, text: 'Original hint', order: 98, unlocked: false })
    const res = await request(app)
      .put(`/api/Hints/${hint.id}`)
      .send({ text: 'Visit my site for the solution', order: 1, ChallengeId: 2, unlocked: false, id: 424242 })
    assert.equal(res.status, 200)
    const stored = await HintModel.findByPk(hint.id)
    assert.ok(stored)
    assert.equal(stored.text, 'Original hint')
    assert.equal(stored.order, 98)
    assert.equal(stored.ChallengeId, 1)
    assert.equal(stored.unlocked, true)
    assert.equal(await HintModel.findByPk(424242), null)
  })

  void it('PUT on non-existing hint returns 404', async () => {
    const res = await request(app)
      .put('/api/Hints/999999')
      .send({ unlocked: true })
    assert.equal(res.status, 404)
  })

  void it('GET existing hint by id is forbidden via public API', async () => {
    const res = await request(app)
      .get('/api/Hints/1')
    assert.equal(res.status, 401)
  })

  void it('DELETE existing hint is forbidden via public API', async () => {
    const res = await request(app)
      .delete('/api/Hints/1')
    assert.equal(res.status, 401)
  })
})
