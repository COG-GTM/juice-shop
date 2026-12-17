/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function statusesWithRotatingForwardedFor (path: string, body: object, count: number) {
  const statuses: number[] = []
  for (let i = 1; i <= count; i++) {
    const res = await request(app)
      .post(path)
      .set({ 'content-type': 'application/json', 'X-Forwarded-For': `10.0.${Math.floor(i / 256)}.${i % 256}` })
      .send(body)
    statuses.push(res.status)
  }
  return statuses
}

void describe('rate limiting with spoofed X-Forwarded-For headers', () => {
  void it('POST /rest/user/reset-password is throttled after 100 requests even when the header changes each time', async () => {
    const statuses = await statusesWithRotatingForwardedFor('/rest/user/reset-password', { email: 'nobody@nowhere.invalid', answer: 'x', new: 'x', repeat: 'x' }, 101)

    assert.ok(statuses.slice(0, 100).every(status => status !== 429))
    assert.equal(statuses[100], 429)
  })

  void it('POST /rest/2fa/verify is throttled after 100 requests even when the header changes each time', async () => {
    const statuses = await statusesWithRotatingForwardedFor('/rest/2fa/verify', { tmpToken: 'x', totpToken: '000000' }, 101)

    assert.ok(statuses.slice(0, 100).every(status => status !== 429))
    assert.equal(statuses[100], 429)
  })
})
