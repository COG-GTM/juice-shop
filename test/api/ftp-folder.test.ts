/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import fs from 'node:fs'
import path from 'node:path'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/ftp', () => {
  void it('GET does not serve a directory listing', async () => {
    for (const url of ['/ftp', '/ftp/', '/FTP', '/Ftp/']) {
      const res = await request(app)
        .get(url)
      assert.equal(res.status, 404)
      assert.ok(!res.text.includes('listing directory'))
    }
  })

  void it('GET the legal information file in /ftp', async () => {
    const res = await request(app)
      .get('/ftp/legal.md')
    assert.equal(res.status, 200)
    assert.ok(res.text.includes('# Legal Information'))
  })

  void it('GET an existing order confirmation PDF in /ftp', async () => {
    const file = path.resolve('ftp/order_abcd-0123456789abcdef.pdf')
    fs.writeFileSync(file, '%PDF-1.4')
    try {
      const res = await request(app)
        .get('/ftp/order_abcd-0123456789abcdef.pdf')
      assert.equal(res.status, 200)
      assert.ok(res.headers['content-type']?.includes('application/pdf'))
    } finally {
      fs.unlinkSync(file)
    }
  })

  void it('GET a non-existing order confirmation PDF in /ftp will return a 404 error', async () => {
    const res = await request(app)
      .get('/ftp/order_0000-0000000000000000.pdf')
    assert.equal(res.status, 404)
  })

  for (const file of ['acquisitions.md', 'announcement_encrypted.md', 'incident-support.kdbx', 'eastere.gg', 'encrypt.pyc',
    'coupons_2013.md.bak', 'package.json.bak', 'package-lock.json.bak', 'suspicious_errors.yml', 'doesnotexist.md', 'doesnotexist.pdf']) {
    void it(`GET /ftp/${file} will return a 404 error`, async () => {
      const res = await request(app)
        .get(`/ftp/${file}`)
      assert.equal(res.status, 404)
    })
  }

  for (const file of ['eastere.gg%2500.md', 'eastere.gg%2500.pdf', 'suspicious_errors.yml%2500.md', 'coupons_2013.md.bak%2500.md',
    'package.json.bak%2500.pdf', 'encrypt.pyc%2500.md', '%2fetc%2fos-release%2500.md', 'legal.md%2500.pdf']) {
    void it(`GET /ftp/${file} via Poison Null Byte or encoded slash will return a 404 error`, async () => {
      const res = await request(app)
        .get(`/ftp/${file}`)
        .buffer(true)
      assert.equal(res.status, 404)
    })
  }

  void it('GET a restricted file by tricking route definitions fails', async () => {
    const res = await request(app)
      .get('/ftp///eastere.gg')
    assert.equal(res.status, 404)
  })

  void it('GET a restricted file by appending URL parameter fails', async () => {
    const res = await request(app)
      .get('/ftp/eastere.gg?.md')
    assert.equal(res.status, 404)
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
