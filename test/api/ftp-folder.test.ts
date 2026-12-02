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

function responseText (res: request.Response): string {
  return res.text ?? (Buffer.isBuffer(res.body) ? res.body.toString('utf-8') : '')
}

void describe('/ftp', () => {
  void it('GET does not serve a directory listing', async () => {
    const res = await request(app)
      .get('/ftp')
    assert.equal(res.status, 404)
    assert.ok(!res.text.includes('listing directory'))
  })

  void it('GET /ftp/ does not serve a directory listing', async () => {
    const res = await request(app)
      .get('/ftp/')
    assert.equal(res.status, 404)
    assert.ok(!res.text.includes('listing directory'))
  })

  void it('GET the public legal information file in /ftp', async () => {
    const res = await request(app)
      .get('/ftp/legal.md')
    assert.equal(res.status, 200)
    assert.ok(res.text.includes('# Legal Information'))
  })

  void it('GET a non-existing order confirmation PDF in /ftp will return a 404 error', async () => {
    const res = await request(app)
      .get('/ftp/order_0000-0000000000000000.pdf')
    assert.equal(res.status, 404)
  })

  for (const file of [
    'acquisitions.md',
    'incident-support.kdbx',
    'announcement_encrypted.md',
    'doesnotexist.md',
    'doesnotexist.pdf',
    'doesnotexist.exe',
    'eastere.gg',
    'coupons_2013.md.bak',
    'package.json.bak',
    'package-lock.json.bak',
    'suspicious_errors.yml',
    'encrypt.pyc',
    'eastere.gg%2500.md',
    'eastere.gg%2500.pdf',
    'suspicious_errors.yml%2500.md',
    'coupons_2013.md.bak%2500.md',
    'package.json.bak%2500.md',
    'encrypt.pyc%2500.md',
    'eastere.gg?.md'
  ]) {
    void it(`GET non-public file /ftp/${file} will return a 404 error`, async () => {
      const res = await request(app)
        .get(`/ftp/${file}`)
        .buffer(true)
      assert.equal(res.status, 404)
      assert.ok(!responseText(res).includes('# Planned Acquisitions'))
    })
  }

  void it('GET a restricted file by tricking route definitions does not serve it', async () => {
    const res = await request(app)
      .get('/ftp///eastere.gg')
      .buffer(true)
    assert.ok(res.status === 403 || res.status === 404)
    assert.ok(!responseText(res).includes('Congratulations, you found the easter egg!'))
  })

  void it('GET a file whose name contains a "/" fails with a 403 error', async () => {
    const res = await request(app)
      .get('/ftp/%2fetc%2fos-release%2500.md')
    assert.equal(res.status, 403)
    assert.ok(res.text.includes('Error: File names cannot contain forward slashes!'))
  })

  void it('GET file /ftp/quarantine/juicy_malware_linux_amd_64.url', async () => {
    const res = await request(app)
      .get('/ftp/quarantine/juicy_malware_linux_amd_64.url')
    assert.equal(res.status, 200)
  })

  void it('GET file /ftp/quarantine/juicy_malware_linux_arm_64.url', async () => {
    const res = await request(app)
      .get('/ftp/quarantine/juicy_malware_linux_arm_64.url')
    assert.equal(res.status, 200)
  })

  void it('GET existing file /ftp/quarantine/juicy_malware_macos_64.url', async () => {
    const res = await request(app)
      .get('/ftp/quarantine/juicy_malware_macos_64.url')
    assert.equal(res.status, 200)
  })

  void it('GET existing file /ftp/quarantine/juicy_malware_windows_64.exe.url', async () => {
    const res = await request(app)
      .get('/ftp/quarantine/juicy_malware_windows_64.exe.url')
    assert.equal(res.status, 200)
  })
})
