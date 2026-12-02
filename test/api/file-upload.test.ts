/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import path from 'node:path'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/file-upload', () => {
  void it('POST file valid PDF for client and API', async () => {
    const file = path.resolve(__dirname, '../files/validSizeAndTypeForClient.pdf')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
  })

  void it('POST file too large for client validation but valid for API', async () => {
    const file = path.resolve(__dirname, '../files/invalidSizeForClient.pdf')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
  })

  void it('POST file with illegal type for client validation but valid for API', async () => {
    const file = path.resolve(__dirname, '../files/invalidTypeForClient.exe')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
  })

  void it('POST file type XML deprecated for API', async () => {
    const file = path.resolve(__dirname, '../files/deprecatedTypeForServer.xml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 410)
  })

  void it('POST large XML file near upload size limit', async () => {
    const file = path.resolve(__dirname, '../files/maxSizeForServer.xml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 410)
  })

  void it('POST file type XML with XXE attack against Windows is rejected without disclosing file content', async () => {
    const file = path.resolve(__dirname, '../files/xxeForWindows.xml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 400)
    assert.ok(!res.text.includes('[fonts]'))
  })

  void it('POST file type XML with XXE attack against Linux is rejected without disclosing file content', async () => {
    const file = path.resolve(__dirname, '../files/xxeForLinux.xml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 400)
    assert.ok(!res.text.includes('root:'))
  })

  void it('POST file type XML with Billion Laughs attack is rejected', async () => {
    const file = path.resolve(__dirname, '../files/xxeBillionLaughs.xml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 400)
  })

  void it('POST file type XML with Quadratic Blowup attack is rejected', async () => {
    const file = path.resolve(__dirname, '../files/xxeQuadraticBlowup.xml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 400)
  })

  void it('POST file type XML with dev/random attack is rejected', async () => {
    const file = path.resolve(__dirname, '../files/xxeDevRandom.xml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 400)
  })

  void it('POST file type YAML with Billion Laughs-style attack is rejected', async () => {
    const file = path.resolve(__dirname, '../files/yamlBomb.yml')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 400)
  })

  void it('POST file type YAML without anchors is deprecated for API', async () => {
    const res = await request(app)
      .post('/file-upload')
      .attach('file', Buffer.from('complaint: Juice too sweet\n'), 'complaint.yml')
    assert.equal(res.status, 410)
  })

  void it('POST oversized YAML file is rejected', async () => {
    const res = await request(app)
      .post('/file-upload')
      .attach('file', Buffer.from('a: ' + 'x'.repeat(20000) + '\n'), 'large.yml')
    assert.equal(res.status, 413)
  })

  void it('POST file too large for API', async () => {
    const file = path.resolve(__dirname, '../files/invalidSizeForServer.pdf')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 500)
  })

  void it('POST zip file with directory traversal payload', async () => {
    const file = path.resolve(__dirname, '../files/arbitraryFileWrite.zip')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
  })

  void it('POST zip file with password protection', async () => {
    const file = path.resolve(__dirname, '../files/passwordProtected.zip')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
  })

  void it('POST valid file with tampered content length', { skip: 'Fails on CI/CD pipeline' }, async () => {
    const file = path.resolve(__dirname, '../files/validSizeAndTypeForClient.pdf')
    const res = await request(app)
      .post('/file-upload')
      .set('Content-Length', '42')
      .attach('file', file)
    assert.equal(res.status, 500)
    assert.ok(res.text.includes('Unexpected end of form'))
  })
})
