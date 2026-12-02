/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, mock } from 'node:test'
import fs from 'node:fs'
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
    assert.ok(res.text.includes('<script id="subtitle" type="application/json" data-label="English" data-lang="en">'))
  })

  void it('GET promotion video page encodes subtitles so they cannot break out of the <script> block', async () => {
    const res = await request(app)
      .get('/promotion')
    const match = res.text.match(/<script id="subtitle"[^>]*>([\s\S]*?)<\/script>/)
    assert.ok(match)
    assert.ok(!match[1].includes('<'))
    assert.ok((JSON.parse(match[1]) as string).startsWith('WEBVTT'))
  })

  void it('GET promotion video page neutralizes script injection in subtitles and normalizes CRLF', async () => {
    const payload = '</script><script>alert(`xss`)</script><!--<script>'
    const readFileSync = fs.readFileSync
    const readMock = mock.method(fs, 'readFileSync', (path: fs.PathOrFileDescriptor, options?: any) => {
      if (String(path).endsWith('.vtt')) return `WEBVTT\r\n\r\n00:00:01.000 --> 00:00:03.000\r\n${payload}\r\n`
      return readFileSync(path, options)
    })
    try {
      const res = await request(app)
        .get('/promotion')
      assert.ok(!res.text.includes('<script>alert'))
      const match = res.text.match(/<script id="subtitle"[^>]*>([\s\S]*?)<\/script>/)
      assert.ok(match)
      assert.ok(!match[1].includes('<'))
      const subs = JSON.parse(match[1]) as string
      assert.ok(subs.includes(payload))
      assert.ok(!subs.includes('\r'))
    } finally {
      readMock.mock.restore()
    }
  })
})

void describe('/video', () => {
  void it('GET promotion video is publicly accessible', async () => {
    const res = await request(app)
      .get('/video')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('video/mp4'))
  })
})
