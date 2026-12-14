/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import fsPromises from 'node:fs/promises'
import crypto from 'node:crypto'
import net, { type AddressInfo } from 'node:net'
import os from 'node:os'
import path from 'node:path'
import chai from 'chai'
import sinon from 'sinon'
import * as utils from '../../lib/utils'
import { findFilesWithCodeChallenges } from '../../lib/codingChallenges'
import { readFixes } from '../../routes/vulnCodeFixes'
const expect = chai.expect

describe('untrusted parsing regressions', () => {
  let server: net.Server
  let requests: number
  let baseUrl: string
  let respond: (socket: net.Socket) => void
  const httpResponse = (body: string | Buffer) => Buffer.concat([Buffer.from('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n'), Buffer.from(body)])

  before(async () => {
    server = net.createServer(socket => {
      requests++
      socket.once('data', () => { respond(socket) })
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })

  after(() => { server.close() })

  beforeEach(() => {
    requests = 0
    respond = (socket) => { socket.end(httpResponse('payload')) }
  })

  afterEach(() => { sinon.restore() })

  describe('extractFilename', () => {
    it('strips encoded path separators from the file name', () => {
      expect(utils.extractFilename('https://example.com/..%2F..%2Fserver.ts')).to.equal('server.ts')
      expect(utils.extractFilename('https://example.com/..%5C..%5Cserver.ts')).to.equal('server.ts')
      expect(utils.extractFilename('https://example.com/..')).to.equal('')
    })
  })

  describe('downloadToFile', () => {
    it('does not fetch internal addresses', async () => {
      const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'download-regression-'))
      const destination = path.join(folder, 'overlay.png')
      await utils.downloadToFile(`${baseUrl}/overlay.png`, destination)
      const written = fs.existsSync(destination)
      fs.rmSync(folder, { recursive: true, force: true })
      expect(requests).to.equal(0)
      expect(written).to.equal(false)
    })
  })

  describe('fetchFromPublicUrl', () => {
    it('rejects non-http schemes and non-public addresses', async () => {
      for (const url of ['file:///etc/passwd', 'http://127.0.0.1/', 'http://[::1]/', 'http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/', 'http://localhost/']) {
        let error: unknown
        try { await utils.fetchFromPublicUrl(url, 1024) } catch (err) { error = err }
        expect(error, url).to.be.instanceOf(Error).and.not.be.instanceOf(TypeError)
      }
    })

    it('rejects ports that browsers block for fetch', async () => {
      sinon.stub(net.BlockList.prototype, 'check').returns(false)
      for (const url of ['http://93.184.216.34:25/', 'https://93.184.216.34:6667/']) {
        let error: unknown
        try { await utils.fetchFromPublicUrl(url, 1024, 500) } catch (err) { error = err }
        expect(String(error), url).to.match(/Port \d+ cannot be fetched/)
      }
    })

    it('classifies public and non-public addresses', () => {
      expect(utils.isPublicIpAddress('93.184.216.34')).to.equal(true)
      expect(utils.isPublicIpAddress('2606:4700:4700::1111')).to.equal(true)
      for (const address of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', '::', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', 'fec0::1', '64:ff9b:1::a00:1', '168.63.129.16']) {
        expect(utils.isPublicIpAddress(address), address).to.equal(false)
      }
    })

    it('stops reading a response larger than the limit', async () => {
      sinon.stub(net.BlockList.prototype, 'check').returns(false)
      respond = (socket) => { socket.end(httpResponse(Buffer.alloc(2048))) }
      let error: unknown
      try { await utils.fetchFromPublicUrl(`${baseUrl}/big`, 1024) } catch (err) { error = err }
      expect(error).to.be.instanceOf(Error).and.not.be.instanceOf(TypeError)
    })

    it('gives up on a response that takes too long', async () => {
      sinon.stub(net.BlockList.prototype, 'check').returns(false)
      respond = (socket) => { setTimeout(() => { socket.end(httpResponse('late')) }, 2000) }
      const started = Date.now()
      let error: unknown
      try { await utils.fetchFromPublicUrl(`${baseUrl}/slow`, 1024, 200) } catch (err) { error = err }
      expect(error).to.be.instanceOf(Error).and.not.be.instanceOf(TypeError)
      expect(Date.now() - started).to.be.below(1500)
    })

    it('rejects a malformed redirect instead of throwing from the response callback', async () => {
      sinon.stub(net.BlockList.prototype, 'check').returns(false)
      respond = (socket) => { socket.end('HTTP/1.1 302 Found\r\nLocation: http://[\r\nConnection: close\r\n\r\n') }
      let error: unknown
      try { await utils.fetchFromPublicUrl(`${baseUrl}/redirect`, 1024) } catch (err) { error = err }
      expect(error).to.be.instanceOf(Error).and.not.be.instanceOf(TypeError)
    })

    it('closes the connection instead of reading the body of an error or redirect response', async () => {
      sinon.stub(net.BlockList.prototype, 'check').returns(false)
      for (const head of ['HTTP/1.1 500 Internal Server Error', `HTTP/1.1 302 Found\r\nLocation: ${baseUrl}/next`]) {
        let closed = false
        respond = (socket) => {
          socket.write(`${head}\r\nContent-Length: 104857600\r\n\r\n`)
          const timer = setInterval(() => { socket.write(Buffer.alloc(64 * 1024)) }, 10)
          socket.on('close', () => { closed = true; clearInterval(timer) })
          socket.on('error', () => { clearInterval(timer) })
        }
        try { await utils.fetchFromPublicUrl(`${baseUrl}/drain`, 1024, 5000, 0) } catch {}
        await new Promise(resolve => setTimeout(resolve, 500))
        expect(closed, head).to.equal(true)
      }
    })

    it('rejects an unexpected protocol upgrade instead of hanging', async () => {
      sinon.stub(net.BlockList.prototype, 'check').returns(false)
      respond = (socket) => { socket.write('HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n') }
      let error: unknown
      try { await utils.fetchFromPublicUrl(`${baseUrl}/upgrade`, 1024, 5000) } catch (err) { error = err }
      expect(error).to.be.instanceOf(Error).and.not.be.instanceOf(TypeError)
    })
  })

  describe('isCrossSiteRequest', () => {
    it('accepts same-site requests forwarded by a reverse proxy', () => {
      expect(utils.isCrossSiteRequest({ headers: { origin: 'http://shop.example', host: 'localhost:3000', 'x-forwarded-host': 'shop.example' } })).to.equal(false)
      expect(utils.isCrossSiteRequest({ headers: { origin: 'http://evil.example', host: 'localhost:3000', 'x-forwarded-host': 'shop.example' } })).to.equal(true)
      expect(utils.isCrossSiteRequest({ headers: { origin: 'https://shop.example', host: 'localhost:3000', 'x-forwarded-host': 'shop.example:443' } })).to.equal(false)
      expect(utils.isCrossSiteRequest({ headers: { origin: 'http://shop.example', host: 'shop.example:80' } })).to.equal(false)
      expect(utils.isCrossSiteRequest({ headers: { origin: 'https://evil.example', host: 'localhost:3000', 'x-forwarded-host': 'shop.example:443' } })).to.equal(true)
    })
  })

  describe('ctfFlag', () => {
    it('does not fall back to the key file committed to the repository', function () {
      if (process.env.CTF_KEY) this.skip()
      const committedKey = fs.readFileSync('ctf.key', 'utf8')
      const flagFromCommittedKey = crypto.createHmac('sha1', committedKey).update('test').digest('hex')
      expect(utils.ctfFlag('test')).to.not.equal(flagFromCommittedKey)
    })
  })

  describe('containsEscaped', () => {
    it('escapes backslashes as well as quotes', () => {
      expect(utils.containsEscaped(JSON.stringify({ text: 'a\\b' }), 'a\\b')).to.equal(true)
      expect(utils.containsEscaped(JSON.stringify({ text: 'say "hi"' }), 'say "hi"')).to.equal(true)
    })
  })

  describe('matchesEtcPasswdFile', () => {
    it('still recognizes a passwd file', () => {
      expect(utils.matchesEtcPasswdFile('root:x:0:0:root:/root:/bin/bash')).to.equal(true)
    })

    it('checks long input quickly', () => {
      const started = Date.now()
      expect(utils.matchesEtcPasswdFile('a'.repeat(50000))).to.equal(false)
      expect(Date.now() - started).to.be.below(200)
    })
  })

  describe('readFixes', () => {
    it('does not keep an empty result for an unknown key', () => {
      const key = `regressionKey${crypto.randomUUID().replace(/-/g, '')}`
      const fixFile = `data/static/codefixes/${key}_1.ts`
      expect(readFixes(key).fixes).to.have.length(0)
      fs.writeFileSync(fixFile, 'fix')
      try {
        expect(readFixes(key).fixes).to.have.length(1)
      } finally {
        fs.rmSync(fixFile, { force: true })
      }
    })
  })

  describe('dependencies', () => {
    const manifest = JSON.parse(fs.readFileSync('package.json', 'utf8'))

    it('does not depend on the notevil sandbox, which has no fixed release', () => {
      expect(manifest.dependencies).to.not.have.property('notevil')
    })

    it('uses a file-type release without the infinite loop on malformed input', () => {
      const [major, minor, patch] = JSON.parse(fs.readFileSync('node_modules/file-type/package.json', 'utf8')).version.split('.').map(Number)
      expect(major * 1e6 + minor * 1e3 + patch).to.be.at.least(21003001)
      expect(manifest.dependencies['file-type']).to.match(/^\^(2[1-9]|[3-9]\d)\./)
    })
  })

  describe('findFilesWithCodeChallenges', () => {
    it('reads files without a separate stat check first', async () => {
      const lstat = sinon.spy(fsPromises, 'lstat')
      const matches = await findFilesWithCodeChallenges(['./routes/vulnCodeFixes.ts', './routes/login.ts'])
      expect(lstat.called).to.equal(false)
      expect(matches.map(m => path.basename(m.path))).to.include('login.ts')
    })

    it('finds snippets in directories on platforms where reading a directory returns data', async () => {
      const readFile = fsPromises.readFile.bind(fsPromises)
      sinon.stub(fsPromises, 'readFile').callsFake(async (file: any, options?: any) => {
        if (fs.statSync(file).isDirectory()) return ''
        return await readFile(file, options)
      })
      const matches = await findFilesWithCodeChallenges(['./routes'])
      expect(matches.map(m => path.basename(m.path))).to.include('login.ts')
    })

    it('does not follow links to other directories', async () => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), 'snippet-links-'))
      const marker = '// vuln-code' + '-snippet start test\n'
      fs.mkdirSync(path.join(root, 'scanned'))
      fs.mkdirSync(path.join(root, 'outside'))
      fs.writeFileSync(path.join(root, 'scanned', 'inside.ts'), marker)
      fs.writeFileSync(path.join(root, 'outside', 'outside.ts'), marker)
      fs.symlinkSync(path.join(root, 'outside'), path.join(root, 'scanned', 'linked'), 'junction')
      const matches = await findFilesWithCodeChallenges([path.join(root, 'scanned')])
      fs.rmSync(root, { recursive: true, force: true })
      expect(matches.map(m => path.basename(m.path))).to.deep.equal(['inside.ts'])
    })
  })
})
