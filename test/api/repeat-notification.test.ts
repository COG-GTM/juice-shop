/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { challenges, notifications } from '../../data/datacache'
import * as challengeUtils from '../../lib/challengeUtils'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/repeat-notification', () => {
  void it('GET triggers repeating notification without passing a challenge', async () => {
    const res = await request(app)
      .get('/rest/repeat-notification')

    assert.equal(res.status, 200)
  })

  void it('GET triggers repeating notification passing an unsolved challenge', async () => {
    const res = await request(app)
      .get('/rest/repeat-notification?challenge=Retrieve%20Blueprint')

    assert.equal(res.status, 200)
  })

  void it('GET triggers repeating notification passing a solved challenge', async () => {
    const res = await request(app)
      .get('/rest/repeat-notification?challenge=Error%20Handling')

    assert.equal(res.status, 200)
  })
})

void describe('/rest/repeat-notification queue', () => {
  void it('GET repeated for a solved challenge keeps a single queued notification', async () => {
    challengeUtils.solve(challenges.privacyPolicyChallenge)
    const challengeName = encodeURIComponent(challenges.privacyPolicyChallenge.name)

    for (let i = 0; i < 25; i++) {
      const res = await request(app).get(`/rest/repeat-notification?challenge=${challengeName}`)
      assert.equal(res.status, 200)
    }

    assert.equal(notifications.filter(({ key }) => key === 'privacyPolicyChallenge').length, 1)
  })

  void it('GET with a challenge name encoded twice by the score board repeats its notification', async () => {
    challenges.privacyPolicyChallenge.solved = true
    notifications.splice(0, notifications.length)
    const challengeName = encodeURIComponent(encodeURIComponent(challenges.privacyPolicyChallenge.name))

    const res = await request(app).get(`/rest/repeat-notification?challenge=${challengeName}`)

    assert.equal(res.status, 200)
    assert.equal(notifications.filter(({ key }) => key === 'privacyPolicyChallenge').length, 1)
  })

  void it('GET with a malformed challenge name is ignored', async () => {
    const res = await request(app).get('/rest/repeat-notification?challenge=%25E0%25A4%25A')

    assert.equal(res.status, 200)
  })

  void it('GET with a repeated challenge parameter is ignored', async () => {
    const res = await request(app).get('/rest/repeat-notification?challenge=a&challenge=b')

    assert.equal(res.status, 200)
  })
})
