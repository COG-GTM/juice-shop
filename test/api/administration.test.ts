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

void describe('/rest/admin/application-version', () => {
  void it('GET application version from package.json', async () => {
    const res = await request(app)
      .get('/rest/admin/application-version')

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.version, utils.version())
  })
})

void describe('/rest/admin/application-configuration', () => {
  void it('GET application configuration', async () => {
    const res = await request(app)
      .get('/rest/admin/application-configuration')

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.config, 'object')
    assert.ok(res.body.config !== null)
    assert.equal(typeof res.body.config.application.name, 'string')
    assert.equal(typeof res.body.config.hackingInstructor.isEnabled, 'boolean')
    assert.equal(res.body.config.application.domain, config.get('application.domain'))
    assert.equal(res.body.config.hackingInstructor.hintPlaybackSpeed, config.get('hackingInstructor.hintPlaybackSpeed'))
    assert.deepEqual(res.body.config.application.googleOauth.authorizedRedirects, config.get('application.googleOauth.authorizedRedirects'))
    assert.deepEqual(res.body.config.ctf.systemWideNotifications, config.get('ctf.systemWideNotifications'))
  })

  void it('GET application configuration does not expose internal or secret-bearing settings', async () => {
    const res = await request(app)
      .get('/rest/admin/application-configuration')

    assert.equal(res.status, 200)
    const { config } = res.body
    assert.equal(config.server, undefined)
    assert.equal(config.memories, undefined)
    assert.equal(config.products, undefined)
    assert.equal(config.ctf.countryMapping, undefined)
    assert.equal(config.application.chatBot.llmApiUrl, undefined)
    assert.equal(config.application.chatBot.model, undefined)
    assert.ok(!JSON.stringify(config).includes('geoStalking'))
  })
})
