/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import * as utils from '../../lib/utils'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/app-info', () => {
  void it('GET application metadata', async () => {
    const res = await request(app)
      .get('/rest/app-info')

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.deepEqual(Object.keys(res.body).sort(), ['environment', 'name', 'version'])
    assert.equal(res.body.name, config.get<string>('application.name'))
    assert.equal(res.body.version, config.get<boolean>('application.showVersionNumber') ? utils.version() : '')
    assert.equal(res.body.environment, process.env.NODE_ENV ?? '')
  })
})
