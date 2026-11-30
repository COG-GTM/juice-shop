/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import path from 'node:path'
import fs from 'node:fs'
import http from 'node:http'
import { type AddressInfo } from 'node:net'
import { UserModel } from '../../models/user'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/profile/image/file', () => {
  void it('POST profile image file valid for JPG format', async () => {
    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .attach('file', file)
      .redirects(0)

    assert.equal(res.status, 302)
  })

  void it('POST profile image file invalid type', async () => {
    const file = path.resolve(__dirname, '../files/invalidProfileImageType.docx')

    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .attach('file', file)

    assert.equal(res.status, 415)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes(`${config.get<string>('application.name')} (Express`))
    assert.ok(res.text.includes('Error: Profile image upload does not accept this file type'))
  })

  void it('POST profile image file forbidden for anonymous user', async () => {
    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    const res = await request(app)
      .post('/profile/image/file')
      .attach('file', file)

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('Error: Blocked illegal activity'))
  })
})

void describe('/profile/image/url', () => {
  const uploadsDir = 'frontend/dist/frontend/assets/public/images/uploads'
  let imageServer: http.Server
  let imageServerUrl: string

  before(async () => {
    fs.mkdirSync(uploadsDir, { recursive: true })
    imageServer = http.createServer((req, res) => {
      if (req.url?.endsWith('.svg')) {
        res.writeHead(200, { 'Content-Type': 'image/svg+xml' })
        res.end('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(`xss`)</script></svg>')
      } else if (req.url === '/real.png') {
        res.writeHead(200, { 'Content-Type': 'image/png' })
        res.end(Buffer.concat([Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]), Buffer.from('png body')]))
      } else if (req.url === '/real.gif') {
        res.writeHead(200, { 'Content-Type': 'image/gif' })
        res.end(Buffer.from('GIF89a gif body'))
      } else if (req.url === '/disguised.png') {
        res.writeHead(200, { 'Content-Type': 'image/png' })
        res.end('<html><script>alert(`xss`)</script></html>')
      } else {
        res.writeHead(200, { 'Content-Type': 'image/jpeg' })
        res.end(fs.readFileSync(path.resolve(__dirname, '../files/validProfileImage.jpg')))
      }
    })
    await new Promise<void>((resolve) => imageServer.listen(0, '127.0.0.1', resolve))
    imageServerUrl = `http://127.0.0.1:${(imageServer.address() as AddressInfo).port}`
  })

  after(async () => {
    await new Promise<void>((resolve) => imageServer.close(() => { resolve() }))
  })

  function jimUploadsState () {
    return ['jpg', 'jpeg', 'png', 'gif', 'svg'].map((ext) => {
      const file = `${uploadsDir}/2.${ext}`
      return fs.existsSync(file) ? `${file}@${fs.statSync(file).mtimeMs}` : null
    })
  }

  async function uploadImageUrlAsJim (imageUrl: string) {
    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })
    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', imageUrl)
      .redirects(0)
    assert.equal(res.status, 302)
    return await UserModel.findByPk(2)
  }

  void it('POST profile image URL stores raster image under detected extension', async () => {
    const user = await uploadImageUrlAsJim(`${imageServerUrl}/cat.png`)
    assert.equal(user?.profileImage, '/assets/public/images/uploads/2.jpg')
    assert.deepEqual(fs.readFileSync(`${uploadsDir}/2.jpg`), fs.readFileSync(path.resolve(__dirname, '../files/validProfileImage.jpg')))
  })

  void it('POST profile image URL stores PNG and GIF under detected extension', async () => {
    let user = await uploadImageUrlAsJim(`${imageServerUrl}/real.png`)
    assert.equal(user?.profileImage, '/assets/public/images/uploads/2.png')
    assert.ok(fs.readFileSync(`${uploadsDir}/2.png`).toString().endsWith('png body'))
    user = await uploadImageUrlAsJim(`${imageServerUrl}/real.gif`)
    assert.equal(user?.profileImage, '/assets/public/images/uploads/2.gif')
    assert.equal(fs.readFileSync(`${uploadsDir}/2.gif`).toString(), 'GIF89a gif body')
  })

  void it('POST profile image URL does not store SVG on own origin', async () => {
    const imageUrl = `${imageServerUrl}/evil.svg`
    const uploadsBefore = jimUploadsState()
    const user = await uploadImageUrlAsJim(imageUrl)
    assert.equal(user?.profileImage, imageUrl)
    assert.deepEqual(jimUploadsState(), uploadsBefore)
  })

  void it('POST profile image URL does not store non-image content disguised by extension', async () => {
    const imageUrl = `${imageServerUrl}/disguised.png`
    const uploadsBefore = jimUploadsState()
    const user = await uploadImageUrlAsJim(imageUrl)
    assert.equal(user?.profileImage, imageUrl)
    assert.deepEqual(jimUploadsState(), uploadsBefore)
  })

  void it('POST profile image URL valid for image available online', async () => {
    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', 'cataas.com/cat')
      .redirects(0)

    assert.equal(res.status, 302)
  })

  void it('POST profile image URL redirects even for invalid image URL', async () => {
    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', 'https://notanimage.here/100/100')
      .redirects(0)

    assert.equal(res.status, 302)
  })

  void it('POST profile image URL forbidden for anonymous user', { skip: 'FIXME runs into "socket hang up"' }, async () => {
    const res = await request(app)
      .post('/profile/image/url')
      .field('imageUrl', 'cataas.com/cat')

    assert.equal(res.status, 500)
    assert.ok(res.headers['content-type']?.includes('text/html'))
    assert.ok(res.text.includes('Error: Blocked illegal activity'))
  })

  void it('POST valid image with tampered content length', { skip: 'Fails on CI/CD pipeline' }, async () => {
    const file = path.resolve(__dirname, '../files/validProfileImage.jpg')

    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })

    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .set('Content-Length', '42')
      .attach('file', file)
      .redirects(0)

    assert.equal(res.status, 500)
    assert.ok(res.text.includes('Unexpected end of form'))
  })
})
