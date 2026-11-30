/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import http from 'node:http'
import { EventEmitter } from 'node:events'
import { PassThrough } from 'node:stream'
import dns from 'node:dns'
import { type AddressInfo } from 'node:net'
import sinon from 'sinon'
import chai from 'chai'
import { isPublicAddress, fetchPublicImage } from '../../routes/profileImageUrlUpload'

const expect = chai.expect

async function expectBlocked (url: string, message: RegExp) {
  try {
    await fetchPublicImage(url)
  } catch (err) {
    expect((err as Error).message).to.match(message)
    return
  }
  expect.fail(`request to ${url} was not blocked`)
}

function stubResponse (statusCode: number, headers: Record<string, string>, body: Buffer | string = '') {
  return sinon.stub(http, 'get').callsFake(((url: any, options: any, callback: any) => {
    const req: any = new EventEmitter()
    req.destroy = (err?: Error) => { if (err) req.emit('error', err) }
    const res: any = new PassThrough()
    res.statusCode = statusCode
    res.headers = headers
    process.nextTick(() => {
      callback(res)
      res.end(body)
    })
    return req
  }) as any)
}

describe('profileImageUrlUpload', () => {
  describe('isPublicAddress', () => {
    it('rejects loopback, private, link-local, metadata and special-purpose addresses', () => {
      for (const address of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255',
        '::1', '::', 'fe80::1', 'fc00::1', 'fd00:ec2::254', '::ffff:127.0.0.1', '::ffff:a9fe:a9fe', '64:ff9b::a9fe:a9fe', '2002:7f00:1::', 'not-an-ip']) {
        expect(isPublicAddress(address), address).to.equal(false)
      }
    })

    it('accepts public addresses', () => {
      for (const address of ['8.8.8.8', '1.1.1.1', '2606:4700:4700::1111']) {
        expect(isPublicAddress(address), address).to.equal(true)
      }
    })
  })

  describe('fetchPublicImage', () => {
    let server: http.Server
    let port: number

    before((done) => {
      server = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'image/png' })
        res.end('internal secret')
      }).listen(0, '127.0.0.1', () => {
        port = (server.address() as AddressInfo).port
        done()
      })
    })

    after((done) => {
      server.close(done)
    })

    afterEach(() => {
      sinon.restore()
    })

    it('rejects non-http protocols', async () => {
      await expectBlocked('file:///etc/passwd', /unsupported protocol/)
      await expectBlocked('ftp://example.com/a.png', /unsupported protocol/)
    })

    it('rejects loopback and metadata IP literals', async () => {
      await expectBlocked(`http://127.0.0.1:${port}/`, /non-public address/)
      await expectBlocked(`http://0x7f.1:${port}/`, /non-public address/)
      await expectBlocked(`http://[::ffff:127.0.0.1]:${port}/`, /non-public address/)
      await expectBlocked('http://169.254.169.254/latest/meta-data/', /non-public address/)
    })

    it('rejects hostnames resolving to loopback', async () => {
      await expectBlocked(`http://localhost:${port}/`, /non-public address/)
    })

    it('rejects hostnames when any resolved address is non-public', async () => {
      sinon.stub(dns, 'lookup').callsFake(((hostname: string, options: any, callback: any) => {
        callback(null, [{ address: '8.8.8.8', family: 4 }, { address: '127.0.0.1', family: 4 }])
      }) as any)
      await expectBlocked(`http://rebind.example:${port}/`, /non-public address/)
    })

    it('re-validates redirect targets', async () => {
      stubResponse(302, { location: 'http://169.254.169.254/latest/meta-data/' })
      await expectBlocked('http://images.example/cat.png', /non-public address/)
    })

    it('rejects responses without an image content type', async () => {
      stubResponse(200, { 'content-type': 'text/html' }, '<html></html>')
      await expectBlocked('http://images.example/cat.png', /image content type/)
    })

    it('rejects responses larger than the size limit', async () => {
      stubResponse(200, { 'content-type': 'image/png' }, Buffer.alloc(1024 * 1024 + 1))
      await expectBlocked('http://images.example/cat.png', /maximum size/)
    })

    it('returns the body of a public image', async () => {
      stubResponse(200, { 'content-type': 'image/png' }, 'png')
      expect((await fetchPublicImage('http://images.example/cat.png')).toString()).to.equal('png')
    })
  })
})
