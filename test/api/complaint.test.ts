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
import { login } from './helpers/auth'

let app: Express
const authHeader = { Authorization: 'Bearer ' + security.authorize(), 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/api/Complaints', () => {
  void it('POST new complaint', async () => {
    const res = await request(app)
      .post('/api/Complaints')
      .set(await loginHeader('jim@juice-sh.op', 'ncc-1701'))
      .send({
        message: 'You have no clue what https://github.com/eslint/eslint-scope/issues/39 means, do you???'
      })
    assert.equal(res.status, 201)
    assert.equal(res.body.data.UserId, 2)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.data.id, 'number')
    assert.equal(typeof res.body.data.createdAt, 'string')
    assert.equal(typeof res.body.data.updatedAt, 'string')
  })

  void it('POST new complaint ignores client-supplied UserId', async () => {
    const res = await request(app)
      .post('/api/Complaints')
      .set(await loginHeader('jim@juice-sh.op', 'ncc-1701'))
      .send({ message: 'Filed in the name of Bender', UserId: 3 })
    assert.equal(res.status, 201)
    assert.equal(res.body.data.UserId, 2)
  })

  void it('POST new complaint without known session is unauthorized', async () => {
    const res = await request(app)
      .post('/api/Complaints')
      .set(authHeader)
      .send({ message: 'Who am I?' })
    assert.equal(res.status, 401)
  })

  void it('GET all complaints is forbidden via public API', async () => {
    const res = await request(app)
      .get('/api/Complaints')
    assert.equal(res.status, 401)
  })

  void it('GET all complaints only returns own complaints', async () => {
    const jimHeader = await loginHeader('jim@juice-sh.op', 'ncc-1701')
    const benderHeader = await loginHeader('bender@juice-sh.op', 'OhG0dPlease1nsertLiquor!')

    const jimComplaint = await request(app)
      .post('/api/Complaints')
      .set(jimHeader)
      .send({ message: 'Complaint by Jim' })
    assert.equal(jimComplaint.status, 201)
    const benderComplaint = await request(app)
      .post('/api/Complaints')
      .set(benderHeader)
      .send({ message: 'Complaint by Bender', UserId: 2 })
    assert.equal(benderComplaint.status, 201)

    const res = await request(app)
      .get('/api/Complaints')
      .set(jimHeader)
    assert.equal(res.status, 200)
    assert.ok(res.body.data.length > 0)
    assert.ok(res.body.data.every((complaint: { UserId: number }) => complaint.UserId === 2))
    assert.ok(res.body.data.some((complaint: { id: number }) => complaint.id === jimComplaint.body.data.id))
    assert.ok(!res.body.data.some((complaint: { id: number }) => complaint.id === benderComplaint.body.data.id))
  })

  void it('GET all complaints without known session is unauthorized', async () => {
    const res = await request(app)
      .get('/api/Complaints')
      .set(authHeader)
    assert.equal(res.status, 401)
  })
})

async function loginHeader (email: string, password: string) {
  const { token } = await login(app, { email, password })
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

void describe('/api/Complaints/:id', () => {
  void it('GET existing complaint by id is forbidden', async () => {
    const res = await request(app)
      .get('/api/Complaints/1')
      .set(authHeader)
    assert.equal(res.status, 401)
  })

  void it('PUT update existing complaint is forbidden', async () => {
    const res = await request(app)
      .put('/api/Complaints/1')
      .set(authHeader)
      .send({
        message: 'Should not work...'
      })
    assert.equal(res.status, 401)
  })

  void it('DELETE existing complaint is forbidden', async () => {
    const res = await request(app)
      .delete('/api/Complaints/1')
      .set(authHeader)
    assert.equal(res.status, 401)
  })
})
