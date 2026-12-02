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

void describe('/promotion', () => {
  void it('GET promotion video page is publicly accessible', async () => {
    const res = await request(app)
      .get('/promotion')
    assert.equal(res.status, 200)
  })

  void it('GET promotion video page contains embedded video', async () => {
    const res = await request(app)
      .get('/promotion')
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('<source src="./video" type="video/mp4">'))
  })

  void it('GET promotion video page contains subtitles as <script>', async () => {
    const res = await request(app)
      .get('/promotion')
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('<script id="subtitle" type="text/vtt" data-label="English" data-lang="en">'))
  })
})

void describe('/video', () => {
  void it('GET promotion video is publicly accessible', async () => {
    const res = await request(app)
      .get('/video')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('video/mp4'))
  })

  void it('GET promotion video with valid range returns partial content', async () => {
    const res = await request(app)
      .get('/video')
      .set('Range', 'bytes=0-99')
    assert.equal(res.status, 206)
    assert.equal(res.headers['content-length'], '100')
    assert.match(res.headers['content-range'], /^bytes 0-99\/\d+$/)
    assert.ok(res.headers['content-type']?.includes('video/mp4'))
  })

  void it('GET promotion video with range beyond file size is rejected', async () => {
    const res = await request(app)
      .get('/video')
      .set('Range', 'bytes=999999999-')
    assert.equal(res.status, 416)
    assert.match(res.headers['content-range'], /^bytes \*\/\d+$/)
  })

  void it('GET promotion video with malformed range is rejected', async () => {
    const res = await request(app)
      .get('/video')
      .set('Range', 'bytes=abc-def')
    assert.equal(res.status, 416)
  })

  void it('GET promotion video with non-numeric range end is rejected', async () => {
    const res = await request(app)
      .get('/video')
      .set('Range', 'bytes=0-invalid')
    assert.equal(res.status, 416)
  })

  void it('GET promotion video with failed precondition returns 412 without error page', async () => {
    const res = await request(app)
      .get('/video')
      .set('If-Match', '"does-not-match"')
    assert.equal(res.status, 412)
    assert.ok(!res.text.includes('videoHandler'))
  })
})
