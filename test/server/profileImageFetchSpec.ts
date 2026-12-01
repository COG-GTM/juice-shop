/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import dns from 'node:dns'
import http from 'node:http'
import net, { type AddressInfo } from 'node:net'
import { fetchProfileImage, isPublicAddress, parseProfileImageUrl, ProfileImageFetchError, MAX_PROFILE_IMAGE_BYTES } from '../../lib/profileImageFetch'

const expect = chai.expect

const allowLocalHttp = { isAllowedAddress: () => true, allowedProtocols: ['http:'] }
const httpOnly = { allowedProtocols: ['http:'] }

const png = Buffer.from('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4b60000000049454e44ae426082', 'hex')

async function expectRejected (promise: Promise<unknown>, message: RegExp) {
  try {
    await promise
  } catch (error) {
    expect(error).to.be.instanceOf(ProfileImageFetchError)
    expect((error as Error).message).to.match(message)
    return
  }
  expect.fail('expected fetchProfileImage to reject')
}

describe('profileImageFetch', () => {
  describe('isPublicAddress', () => {
    it('blocks loopback, private, link-local, CGNAT, cloud platform and IPv4-mapped addresses', () => {
      for (const address of ['127.0.0.1', '168.63.129.16', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '::1', '::', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:169.254.169.254', 'localhost']) {
        expect(isPublicAddress(address), address).to.equal(false)
      }
    })

    it('allows public addresses', () => {
      for (const address of ['93.184.216.34', '8.8.8.8', '2606:4700:4700::1111']) {
        expect(isPublicAddress(address), address).to.equal(true)
      }
    })
  })

  describe('parseProfileImageUrl', () => {
    it('rejects non-http(s) schemes, credentials, relative URLs and non-strings', () => {
      for (const url of ['file:///etc/passwd', 'gopher://127.0.0.1:6379/_INFO', 'ftp://example.com/a.png', 'data:image/png;base64,AAAA', 'https://user:pass@example.com/a.png', 'cataas.com/cat', 42]) {
        expect(() => parseProfileImageUrl(url), String(url)).to.throw(ProfileImageFetchError)
      }
    })

    it('rejects ports reserved for non-HTTP protocols', () => {
      for (const url of ['http://example.com:25/a.png', 'https://example.com:22/a.png', 'http://example.com:6667/a.png', 'http://93.184.216.34:10080/a.png']) {
        expect(() => parseProfileImageUrl(url), url).to.throw(ProfileImageFetchError, /port is not allowed/)
      }
      expect(parseProfileImageUrl('https://example.com:8443/a.png').port).to.equal('8443')
    })

    it('accepts absolute http and https URLs', () => {
      expect(parseProfileImageUrl('https://example.com/a.png').hostname).to.equal('example.com')
      expect(parseProfileImageUrl('http://example.com/a.png').hostname).to.equal('example.com')
    })
  })

  describe('fetchProfileImage', () => {
    it('refuses http URLs pointing at internal addresses without connecting', async () => {
      await expectRejected(fetchProfileImage('http://127.0.0.1:3000/'), /not allowed/)
      await expectRejected(fetchProfileImage('http://169.254.169.254/latest/meta-data/iam/security-credentials/'), /not allowed/)
    })

    it('refuses https URLs pointing at internal addresses', async () => {
      for (const url of ['https://127.0.0.1:3000/', 'https://169.254.169.254/latest/meta-data/', 'https://[::1]/', 'https://192.168.0.1/', 'https://localhost/a.png']) {
        await expectRejected(fetchProfileImage(url), /not allowed/)
      }
    })

    let server: http.Server
    let baseUrl: string
    let hits: string[]

    before((done) => {
      const routes: Record<string, [number, http.OutgoingHttpHeaders, string | Buffer]> = {
        '/image.png': [200, { 'content-type': 'image/png' }, png],
        '/latest/meta-data/iam/security-credentials/role': [200, { 'content-type': 'text/plain' }, 'AccessKeyId=SECRET'],
        '/disguised.jpg': [200, { 'content-type': 'image/jpeg' }, 'AccessKeyId=SECRET'],
        '/svg': [200, { 'content-type': 'image/svg+xml' }, '<svg xmlns="http://www.w3.org/2000/svg"/>'],
        '/redirect.png': [302, { location: '/latest/meta-data/iam/security-credentials/role' }, ''],
        '/huge.png': [200, { 'content-type': 'image/png' }, Buffer.concat([png, Buffer.alloc(MAX_PROFILE_IMAGE_BYTES)])]
      }
      server = http.createServer((req, res) => {
        hits.push(req.url ?? '')
        if (req.url === '/slow.png') {
          setTimeout(() => { res.writeHead(200, { 'content-type': 'image/png' }); res.end(png) }, 150)
          return
        }
        const [status, headers, body] = routes[req.url ?? ''] ?? [404, {}, '']
        res.writeHead(status, headers)
        res.end(body)
      })
      server.listen(0, '127.0.0.1', () => {
        baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
        done()
      })
    })

    beforeEach(() => { hits = [] })

    after((done) => { server.close(done) })

    it('refuses loopback, metadata and private IP literals without connecting', async () => {
      for (const url of [`${baseUrl}/image.png`, 'http://169.254.169.254/latest/meta-data/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://10.0.0.1/', 'http://0x7f000001/', 'http://2130706433/']) {
        await expectRejected(fetchProfileImage(url, httpOnly), /not allowed/)
      }
      expect(hits).to.deep.equal([])
    })

    it('refuses hostnames that resolve to internal addresses', async () => {
      await expectRejected(fetchProfileImage(baseUrl.replace('127.0.0.1', 'localhost') + '/image.png', httpOnly), /not allowed/)
      expect(hits).to.deep.equal([])
    })

    it('refuses hostnames whose DNS answers mix public and internal addresses', async () => {
      const lookupStub = sinon.stub(dns, 'lookup').callsFake(((_hostname: string, _options: unknown, callback: (...args: any[]) => void) => {
        callback(null, [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }])
      }) as any)
      try {
        await expectRejected(fetchProfileImage(baseUrl.replace('127.0.0.1', 'mixed.example') + '/image.png', httpOnly), /not allowed/)
      } finally {
        lookupStub.restore()
      }
      expect(hits).to.deep.equal([])
    })

    it('counts DNS resolution against the request deadline', async () => {
      const lookupStub = sinon.stub(dns, 'lookup').callsFake((() => {}) as any)
      const startedAt = Date.now()
      try {
        await expectRejected(fetchProfileImage('http://stalled.example/image.png', { ...httpOnly, timeoutMs: 50 }), /timed out/)
      } finally {
        lookupStub.restore()
      }
      expect(Date.now() - startedAt).to.be.below(1000)
    })

    it('gives the download only the time left after DNS resolution', async () => {
      const lookupStub = sinon.stub(dns, 'lookup').callsFake(((_hostname: string, _options: unknown, callback: (...args: any[]) => void) => {
        setTimeout(() => { callback(null, [{ address: '127.0.0.1', family: 4 }]) }, 150)
      }) as any)
      try {
        await expectRejected(fetchProfileImage(baseUrl.replace('127.0.0.1', 'slow-dns.example') + '/slow.png', { ...allowLocalHttp, timeoutMs: 250 }), /timed out/)
      } finally {
        lookupStub.restore()
      }
    })

    it('returns a verified image from an allowed host', async () => {
      const image = await fetchProfileImage(`${baseUrl}/image.png`, allowLocalHttp)
      expect(image.extension).to.equal('png')
      expect(image.data.equals(png)).to.equal(true)
    })

    it('does not follow redirects', async () => {
      await expectRejected(fetchProfileImage(`${baseUrl}/redirect.png`, allowLocalHttp), /status 302/)
      expect(hits).to.deep.equal(['/redirect.png'])
    })

    it('rejects protocol upgrade responses instead of hanging', async () => {
      const upgradeServer = net.createServer((socket) => {
        socket.once('data', () => socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'))
      })
      await new Promise<void>((resolve) => upgradeServer.listen(0, '127.0.0.1', resolve))
      try {
        await expectRejected(fetchProfileImage(`http://127.0.0.1:${(upgradeServer.address() as AddressInfo).port}/upgrade.png`, { ...allowLocalHttp, timeoutMs: 1000 }), /status 101/)
      } finally {
        upgradeServer.close()
      }
    })

    it('rejects non-image responses, disguised content, SVG and oversized bodies', async () => {
      await expectRejected(fetchProfileImage(`${baseUrl}/latest/meta-data/iam/security-credentials/role`, allowLocalHttp), /did not return an image/)
      await expectRejected(fetchProfileImage(`${baseUrl}/disguised.jpg`, allowLocalHttp), /does not match/)
      await expectRejected(fetchProfileImage(`${baseUrl}/svg`, allowLocalHttp), /JPEG, PNG or GIF/)
      await expectRejected(fetchProfileImage(`${baseUrl}/huge.png`, allowLocalHttp), /too large/)
      await expectRejected(fetchProfileImage(`${baseUrl}/missing.png`, allowLocalHttp), /status 404/)
    })
  })
})
