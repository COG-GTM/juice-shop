/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import fs from 'node:fs'
import path from 'node:path'
import { challenges } from '../../data/datacache'
import * as utils from '../../lib/utils'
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

  if (utils.isChallengeEnabled(challenges.xxeFileDisclosureChallenge) || utils.isChallengeEnabled(challenges.xxeDosChallenge)) {
    void it('POST file type XML with XXE attack against Windows', async () => {
      const file = path.resolve(__dirname, '../files/xxeForWindows.xml')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', file)
      assert.equal(res.status, 410)
    })

    void it('POST file type XML with XXE attack against Linux', async () => {
      const file = path.resolve(__dirname, '../files/xxeForLinux.xml')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', file)
      assert.equal(res.status, 410)
    })

    void it('POST file type XML with Billion Laughs attack is caught by parser', async () => {
      const file = path.resolve(__dirname, '../files/xxeBillionLaughs.xml')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', file)
      assert.equal(res.status, 410)
      assert.ok(res.text.includes('Detected an entity reference loop'))
    })

    void it('POST file type XML with Quadratic Blowup attack', async () => {
      const file = path.resolve(__dirname, '../files/xxeQuadraticBlowup.xml')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', file)
      assert.ok(res.status >= 410)
    })

    void it('POST file type XML with dev/random attack', async () => {
      const file = path.resolve(__dirname, '../files/xxeDevRandom.xml')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', file)
      assert.ok(res.status >= 410)
    })
  }

  if (utils.isChallengeEnabled(challenges.yamlBombChallenge)) {
    void it('POST file type YAML with Billion Laughs-style attack', async () => {
      const file = path.resolve(__dirname, '../files/yamlBomb.yml')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', file)
      assert.ok(res.status >= 410)
    })
  }

  void it('POST file too large for API', async () => {
    const file = path.resolve(__dirname, '../files/invalidSizeForServer.pdf')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 500)
  })

  void it('POST zip file with directory traversal payload', async () => {
    const file = path.resolve(__dirname, '../files/arbitraryFileWrite.zip')
    const legalFile = path.resolve('ftp/legal.md')
    const legalBefore = fs.readFileSync(legalFile, 'utf8')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
    await new Promise((resolve) => setTimeout(resolve, 1000))
    assert.equal(fs.readFileSync(legalFile, 'utf8'), legalBefore)
  })

  void it('POST zip file with directory traversal payload into frontend', async () => {
    const file = path.resolve(__dirname, '../files/videoExploit.zip')
    const target = path.resolve('frontend/dist/frontend/assets/public/videos/owasp_promo.vtt')
    const targetBefore = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
    await new Promise((resolve) => setTimeout(resolve, 1000))
    assert.equal(fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null, targetBefore)
  })

  void it('POST zip file exceeding the cumulative extraction size limit keeps existing attachment', async () => {
    const file = path.resolve(__dirname, '../files/oversizedArchive.zip')
    const dir = path.resolve('uploads/complaints')
    const files = ['oversized-marker.txt', 'oversized-first.txt', 'oversized.txt'].map((name) => path.join(dir, name))
    const [marker, first, target] = files
    const originals = files.map((file) => fs.existsSync(file) ? fs.readFileSync(file) : null)
    try {
      fs.rmSync(marker, { force: true })
      fs.rmSync(first, { force: true })
      fs.writeFileSync(target, 'existing attachment')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', file)
      assert.equal(res.status, 204)
      await new Promise((resolve) => setTimeout(resolve, 1000))
      assert.equal(fs.readFileSync(marker, 'utf8'), 'extracted before limit')
      assert.equal(fs.statSync(first).size, 600000)
      assert.equal(fs.readFileSync(target, 'utf8'), 'existing attachment')
      assert.equal(fs.readdirSync(dir).filter((name) => name.endsWith('.part')).length, 0)
    } finally {
      files.forEach((file, i) => {
        const original = originals[i]
        if (original != null) fs.writeFileSync(file, original)
        else fs.rmSync(file, { force: true })
      })
    }
  })

  void it('POST zip file with null byte in entry name is skipped', async () => {
    const file = path.resolve(__dirname, '../files/nullByteEntry.zip')
    const res = await request(app)
      .post('/file-upload')
      .attach('file', file)
    assert.equal(res.status, 204)
    await new Promise((resolve) => setTimeout(resolve, 1000))
    assert.equal(fs.readdirSync(path.resolve('uploads/complaints')).filter((name) => name.startsWith('nullbyte') || name.endsWith('.part')).length, 0)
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
