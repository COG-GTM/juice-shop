/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import net, { type AddressInfo } from 'node:net'
import path from 'node:path'
import zlib from 'node:zlib'
import request from 'supertest'
import yaml from 'js-yaml'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import * as utils from '../../lib/utils'
import { challenges } from '../../data/datacache'
import { UserModel } from '../../models/user'
import { PrivacyRequestModel } from '../../models/privacyRequests'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express
const authHeader = { Authorization: 'Bearer ' + security.authorize(), 'content-type': 'application/json' }
const seededUser = (yaml.load(fs.readFileSync('data/static/users.yml', 'utf8')) as Array<{ email: string, password: string, securityQuestion: { answer: string } }>)
  .find(user => user.email === 'bjoern@owasp.org') as { email: string, password: string, securityQuestion: { answer: string } }
const bjoern = { email: seededUser.email, password: seededUser.password }
const securityAnswer = seededUser.securityQuestion.answer
const uploadsFolder = 'frontend/dist/frontend/assets/public/images/uploads'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function zipOf (entries: Array<{ name: string, data: Buffer }>) {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const { name, data } of entries) {
    const fileName = Buffer.from(name)
    const compressed = zlib.deflateRawSync(data)
    const crc = zlib.crc32(data)
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(8, 8)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(compressed.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(fileName.length, 26)
    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(8, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(compressed.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(fileName.length, 28)
    central.writeUInt32LE(offset, 42)
    locals.push(local, fileName, compressed)
    centrals.push(central, fileName)
    offset += local.length + fileName.length + compressed.length
  }
  const directory = Buffer.concat(centrals)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(entries.length, 8)
  end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(directory.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directory, end])
}

const settle = async (ms: number) => { await new Promise(resolve => setTimeout(resolve, ms)) }

async function withTemporaryContent (file: string, content: string, test: () => Promise<void>) {
  let original: Buffer | undefined
  try {
    original = fs.readFileSync(file)
  } catch {
    original = undefined
  }
  fs.writeFileSync(file, content)
  try {
    await test()
  } finally {
    if (original !== undefined) fs.writeFileSync(file, original)
    else fs.rmSync(file, { force: true })
  }
}

void describe('complaint file upload', () => {
  const complaintsFolder = path.resolve('uploads/complaints')

  if (utils.isChallengeEnabled(challenges.fileWriteChallenge)) {
    void it('does not extract zip entries outside the complaints folder', async () => {
      const name = `zip-slip-${crypto.randomUUID()}.txt`
      const escaped = path.resolve('uploads', name)
      const target = path.join(complaintsFolder, crypto.createHash('sha256').update(`../${name}`).digest('hex') + '.upload')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', zipOf([{ name: `../${name}`, data: Buffer.from('overwritten') }]), 'complaint.zip')
      assert.equal(res.status, 204)
      await settle(500)
      const written = fs.existsSync(escaped)
      const extracted = fs.existsSync(target)
      for (const file of [escaped, target]) fs.rmSync(file, { force: true })
      assert.equal(written, false)
      assert.ok(extracted, 'the entry was not extracted into the complaints folder under a git-ignored name')
    })

    void it('replaces rather than accumulates files when the same archive is uploaded again', async () => {
      const name = `repeat-${crypto.randomUUID()}.txt`
      const target = path.join(complaintsFolder, crypto.createHash('sha256').update(name).digest('hex') + '.upload')
      const archive = zipOf([{ name, data: Buffer.from('again') }])
      for (let i = 0; i < 3; i++) {
        const res = await request(app).post('/file-upload').attach('file', archive, 'complaint.zip')
        assert.equal(res.status, 204)
        await settle(300)
      }
      const content = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : undefined
      fs.rmSync(target, { force: true })
      assert.equal(content, 'again')
    })

    void it('stops extracting a zip entry that inflates beyond the size limit', async () => {
      const id = crypto.randomUUID()
      const small = path.join(complaintsFolder, crypto.createHash('sha256').update(`small-${id}.txt`).digest('hex') + '.upload')
      const bomb = path.join(complaintsFolder, crypto.createHash('sha256').update(`zip-bomb-${id}.txt`).digest('hex') + '.upload')
      const res = await request(app)
        .post('/file-upload')
        .attach('file', zipOf([{ name: `small-${id}.txt`, data: Buffer.from('ok') }, { name: `zip-bomb-${id}.txt`, data: Buffer.alloc(11 * 1024 * 1024) }]), 'complaint.zip')
      assert.equal(res.status, 204)
      await settle(1500)
      const smallSize = fs.existsSync(small) ? fs.statSync(small).size : undefined
      const bombSize = fs.existsSync(bomb) ? fs.statSync(bomb).size : 0
      for (const file of [small, bomb]) fs.rmSync(file, { force: true })
      assert.equal(smallSize, 2, 'the small entry was not extracted')
      assert.ok(bombSize <= 10 * 1024 * 1024, `extracted ${bombSize} bytes`)
    })

    void it('keeps the saved entry when a replacement inflates beyond the size limit', async () => {
      const name = `kept-${crypto.randomUUID()}.txt`
      const target = path.join(complaintsFolder, crypto.createHash('sha256').update(name).digest('hex') + '.upload')
      await request(app).post('/file-upload').attach('file', zipOf([{ name, data: Buffer.from('original') }]), 'complaint.zip')
      await settle(300)
      await request(app).post('/file-upload').attach('file', zipOf([{ name, data: Buffer.alloc(11 * 1024 * 1024) }]), 'complaint.zip')
      await settle(1500)
      const content = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : undefined
      fs.rmSync(target, { force: true })
      assert.equal(content, 'original')
    })
  }

  void it('does not run JavaScript embedded in an uploaded YAML file', async () => {
    const yaml = 'complaint:\n  toJSON: !!js/function "function () { return \'executed\' + \' by yaml\' }"\n'
    const res = await request(app)
      .post('/file-upload')
      .attach('file', Buffer.from(yaml), 'complaint.yml')
    assert.equal(res.status, 410)
    assert.ok(!res.text.includes('executed by yaml'))
  })

  void it('does not resolve external entities in an uploaded XML file', async () => {
    const res = await request(app)
      .post('/file-upload')
      .attach('file', path.resolve(__dirname, '../files/xxeForLinux.xml'))
    assert.equal(res.status, 410)
    assert.ok(!res.text.includes('root:x:0:0'))
  })

  void it('answers a YAML bomb upload without parsing it', async () => {
    const started = Date.now()
    const res = await request(app)
      .post('/file-upload')
      .attach('file', path.resolve(__dirname, '../files/yamlBomb.yml'))
    assert.equal(res.status, 410)
    assert.ok(Date.now() - started < 1000, `took ${Date.now() - started} ms`)
  })
})

void describe('B2B orders', () => {
  void it('rejects order lines that are code instead of JSON', async () => {
    const res = await request(app)
      .post('/b2b/v2/orders')
      .set(authHeader)
      .send({ orderLinesData: '(function dos() { while(true); })()' })
    assert.equal(res.status, 400)
    assert.ok(!res.text.includes('Infinite loop detected'))
  })

  void it('still accepts order lines in JSON', async () => {
    const res = await request(app)
      .post('/b2b/v2/orders')
      .set(authHeader)
      .send({ cid: 'test', orderLinesData: '[{"productId": 12, "quantity": 10000}]' })
    assert.equal(res.status, 200)
    assert.equal(res.body.cid, 'test')
  })
})

void describe('user profile page', () => {
  void it('does not evaluate a username as code', async () => {
    const { token } = await login(app, bjoern)
    await UserModel.update({ username: '#{7*191}' }, { where: { email: bjoern.email } })
    const res = await request(app).get('/profile').set('Cookie', `token=${token}`)
    assert.equal(res.status, 200)
    assert.ok(!res.text.includes('1337'))
  })

  void it('renders a very long username quickly', async () => {
    const { token } = await login(app, bjoern)
    await UserModel.update({ username: '#{'.repeat(50000) }, { where: { email: bjoern.email } })
    const started = Date.now()
    const res = await request(app).get('/profile').set('Cookie', `token=${token}`)
    await UserModel.update({ username: '' }, { where: { email: bjoern.email } })
    assert.equal(res.status, 200)
    assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`)
  })

  void it('does not copy the stored profile image URL into the Content-Security-Policy', async () => {
    const { token } = await login(app, bjoern)
    await UserModel.update({ profileImage: "https://cdn.example; script-src 'unsafe-inline'" }, { where: { email: bjoern.email } })
    const res = await request(app).get('/profile').set('Cookie', `token=${token}`)
    await UserModel.update({ profileImage: '/assets/public/images/uploads/default.svg' }, { where: { email: bjoern.email } })
    assert.equal(res.status, 200)
    assert.ok(!String(res.headers['content-security-policy']).includes('unsafe-inline'))
  })
})

void describe('profile image URL upload', () => {
  let server: net.Server
  let requests = 0
  let imageUrl: string

  before(async () => {
    server = net.createServer(socket => {
      requests++
      socket.once('data', () => {
        socket.end('HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nConnection: close\r\n\r\n<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>')
      })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    imageUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}/avatar.svg`
  })

  after(() => { server.close() })

  void it('does not fetch internal addresses or store SVG files on the shop', async () => {
    const { token } = await login(app, bjoern)
    const bjoernUser = await UserModel.findOne({ where: { email: bjoern.email } })
    fs.rmSync(`${uploadsFolder}/${bjoernUser?.id}.svg`, { force: true })
    requests = 0
    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', imageUrl)
      .redirects(0)
    assert.equal(res.status, 302)
    const user = await UserModel.findOne({ where: { email: bjoern.email } })
    assert.equal(requests, 0)
    assert.ok(!user?.profileImage.startsWith('/assets/public/images/uploads/'))
    assert.equal(fs.existsSync(`${uploadsFolder}/${user?.id}.svg`), false)
  })

  void it('rejects an overlong image URL before matching it', async () => {
    const { token } = await login(app, bjoern)
    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .field('imageUrl', 'https://example.com/' + 'a'.repeat(100000))
      .redirects(0)
    assert.equal(res.status, 400)
  })

  void it('rejects a cross-site profile image change', async () => {
    const { token } = await login(app, bjoern)
    const res = await request(app)
      .post('/profile/image/url')
      .set('Cookie', `token=${token}`)
      .set('Origin', 'https://attacker.example')
      .field('imageUrl', 'https://example.com/cat.jpg')
      .redirects(0)
    assert.equal(res.status, 403)
  })
})

void describe('profile image file upload', () => {
  void it('does not build the file path from the id in the login token', async () => {
    const forged = 'forged-token-for-path-regression'
    security.authenticatedUsers.put(forged, { data: { id: '../path-regression', email: 'nobody@juice-sh.op' } } as any)
    const target = path.resolve(uploadsFolder, '../path-regression.jpg')
    fs.rmSync(target, { force: true })
    await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${forged}`)
      .attach('file', path.resolve(__dirname, '../files/validProfileImage.jpg'))
      .redirects(0)
    const written = fs.existsSync(target)
    fs.rmSync(target, { force: true })
    assert.equal(written, false)
  })

  void it('only stores allowlisted image types', async () => {
    const { token } = await login(app, bjoern)
    const bmp = Buffer.concat([Buffer.from('BM'), Buffer.alloc(100)])
    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .attach('file', bmp, 'avatar.bmp')
      .redirects(0)
    assert.equal(res.status, 415)
  })

  void it('rejects a cross-site profile image upload', async () => {
    const { token } = await login(app, bjoern)
    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', `token=${token}`)
      .set('Origin', 'https://attacker.example')
      .attach('file', path.resolve(__dirname, '../files/validProfileImage.jpg'))
      .redirects(0)
    assert.equal(res.status, 403)
  })
})

void describe('data erasure', () => {
  void it('does not crash on a token that names a built-in object property', async () => {
    const res = await request(app).get('/dataerasure/').set('Cookie', 'token=constructor')
    assert.equal(res.status, 500)
    const followUp = await request(app).get('/rest/admin/application-version')
    assert.equal(followUp.status, 200)
  })

  void it('ignores render options such as layout in the request body', async () => {
    const { token } = await login(app, bjoern)
    const res = await request(app)
      .post('/dataerasure/')
      .set('Cookie', `token=${token}`)
      .send({ email: bjoern.email, securityAnswer, layout: '../package.json' })
    assert.equal(res.status, 200)
    assert.ok(!res.text.includes('"dependencies"'))
    assert.ok(!res.text.includes('......'))
  })

  void it('requires the correct security answer', async () => {
    const { token } = await login(app, bjoern)
    const user = await UserModel.findOne({ where: { email: bjoern.email } })
    const before = await PrivacyRequestModel.count({ where: { UserId: user?.id } })
    const res = await request(app)
      .post('/dataerasure/')
      .set('Cookie', `token=${token}`)
      .send({ email: bjoern.email, securityAnswer: 'wrong answer' })
    assert.equal(res.status, 401)
    assert.equal(await PrivacyRequestModel.count({ where: { UserId: user?.id } }), before)
  })

  void it('rejects a cross-site erasure request', async () => {
    const { token } = await login(app, bjoern)
    const res = await request(app)
      .post('/dataerasure/')
      .set('Cookie', `token=${token}`)
      .set('Origin', 'https://attacker.example')
      .send({ email: bjoern.email, securityAnswer })
    assert.equal(res.status, 403)
  })

  void it('limits security answer guesses per user', async () => {
    const { token } = await login(app, bjoern)
    for (let i = 0; i < 10; i++) {
      const res = await request(app).post('/dataerasure/').set('Cookie', `token=${token}`).send({ email: bjoern.email, securityAnswer: `guess ${i}` })
      if (res.status === 429) break
      assert.equal(res.status, 401)
    }
    const res = await request(app).post('/dataerasure/').set('Cookie', `token=${token}`).set('X-Forwarded-For', '203.0.113.7').send({ email: bjoern.email, securityAnswer })
    assert.equal(res.status, 429)
  })

  void it('does not let cross-site requests use up a user\'s quota', async () => {
    const seededBender = (yaml.load(fs.readFileSync('data/static/users.yml', 'utf8')) as Array<{ email: string, password: string }>).find(user => user.email === 'bender') as { email: string, password: string }
    const bender = { email: 'bender@juice-sh.op', password: seededBender.password }
    const { token } = await login(app, bender)
    for (let i = 0; i < 11; i++) {
      await request(app).post('/dataerasure/').set('Cookie', `token=${token}`).set('Origin', 'https://attacker.example').send({ email: bender.email, securityAnswer: `guess ${i}` })
    }
    const res = await request(app).post('/dataerasure/').set('Cookie', `token=${token}`).send({ email: bender.email, securityAnswer: 'wrong' })
    assert.equal(res.status, 401)
  })

  void it('does not let anonymous guesses use up a user\'s quota', async () => {
    const jim = { email: 'jim@juice-sh.op', password: 'ncc-1701' }
    const jimUser = await UserModel.findOne({ where: { email: jim.email } })
    for (let i = 0; i < 11; i++) {
      await request(app).post('/dataerasure/').set('X-Forwarded-For', String(jimUser?.id)).send({ email: jim.email, securityAnswer: `guess ${i}` })
    }
    const { token } = await login(app, jim)
    const res = await request(app).post('/dataerasure/').set('Cookie', `token=${token}`).send({ email: jim.email, securityAnswer: 'wrong' })
    assert.equal(res.status, 401)
  })
})

void describe('promotion video', () => {
  const subtitles = 'frontend/dist/frontend/assets/public/videos/owasp_promo.vtt'

  void it('escapes markup in subtitles', async () => {
    const content = 'WEBVTT\n\n00:00.000 --> 00:01.000\n</script><script>alert(`xss`)</script>\n'
    await withTemporaryContent(subtitles, content, async () => {
      let res = await request(app).get('/promotion')
      for (let i = 0; i < 3 && !res.text.includes('<\\/script><script>alert(`xss`)<\\/script>'); i++) {
        fs.writeFileSync(subtitles, content)
        res = await request(app).get('/promotion')
      }
      assert.equal(res.status, 200)
      assert.ok(res.text.includes('<\\/script><script>alert(`xss`)<\\/script>'), 'the injected subtitles were not served escaped')
      assert.ok(!res.text.includes('</script><script>alert(`xss`)</script>'))
    })
  })

  void it('does not recompile the page template from disk on every request', async () => {
    const template = 'views/promotionVideo.pug'
    await request(app).get('/promotion')
    await withTemporaryContent(template, fs.readFileSync(template, 'utf8') + '\n// template-reloaded-marker\n', async () => {
      const res = await request(app).get('/promotion')
      assert.equal(res.status, 200)
      assert.ok(!res.text.includes('template-reloaded-marker'))
    })
  })

  void it('answers an unsatisfiable range with 416', async () => {
    const res = await request(app).get('/video').set('Range', 'bytes=999999999999-')
    assert.equal(res.status, 416)
  })

  void it('serves the first range of a multi-range request', async () => {
    const res = await request(app).get('/video').set('Range', 'bytes=0-99,200-299')
    assert.equal(res.status, 206)
    assert.ok(String(res.headers['content-range']).startsWith('bytes 0-99/'))
  })

  void it('accepts whitespace and empty members in a multi-range request', async () => {
    const res = await request(app).get('/video').set('Range', 'bytes=0-99 , ,200-299')
    assert.equal(res.status, 206)
    assert.ok(String(res.headers['content-range']).startsWith('bytes 0-99/'))
  })

  void it('rejects a multi-range request with a malformed range', async () => {
    const res = await request(app).get('/video').set('Range', 'bytes=0-99,abc')
    assert.equal(res.status, 416)
  })
})

void describe('coding challenge snippets and fixes', () => {
  const infoFile = 'data/static/codefixes/accessLogDisclosureChallenge.info.yml'

  void it('does not reveal the correct fix through key prefixes', async () => {
    const res = await request(app).get('/snippets/fixes/accessLogDisclosureChallenge_1')
    assert.equal(res.status, 404)
  })

  void it('answers keys that name built-in object properties with 404', async () => {
    const res = await request(app).get('/snippets/fixes/__proto__')
    assert.equal(res.status, 404)
    const verdict = await request(app).post('/snippets/fixes').send({ key: '__proto__', selectedFix: 0 })
    assert.equal(verdict.status, 404)
  })

  void it('does not instantiate JavaScript types from hint files', async () => {
    await withTemporaryContent(infoFile, 'hints:\n  - plain hint\n  - !!js/regexp /unsafe/\n', async () => {
      let res
      for (let attempt = 0; attempt < 2; attempt++) {
        res = await request(app).post('/snippets/verdict').send({ key: 'accessLogDisclosureChallenge', selectedLines: [] })
      }
      assert.equal(res?.status, 200)
      assert.equal(res?.body.hint, undefined)
    })
  })

  void it('does not instantiate JavaScript types from fix explanation files', async () => {
    await withTemporaryContent(infoFile, 'fixes:\n  - id: 2\n    explanation: plain explanation\n  - id: 3\n    explanation: !!js/regexp /unsafe/\n', async () => {
      const res = await request(app).post('/snippets/fixes').send({ key: 'accessLogDisclosureChallenge', selectedFix: 1 })
      assert.equal(res.status, 200)
      assert.equal(res.body.explanation, undefined)
    })
  })
})
