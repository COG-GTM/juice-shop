/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import http from 'node:http'
import { type AddressInfo } from 'node:net'
import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import * as security from '../../lib/insecurity'
import { UserModel } from '../../models/user'
import { profileImageUrlUpload } from '../../routes/profileImageUrlUpload'
const expect = chai.expect
chai.use(sinonChai)

describe('profileImageUrlUpload', () => {
  let server: http.Server
  let port: number
  let receivedRequests: number
  let update: sinon.SinonStub
  let res: any
  let next: sinon.SinonSpy

  before(async () => {
    server = http.createServer((req, res) => {
      receivedRequests++
      res.setHeader('Content-Type', 'image/png')
      res.end('PNG')
    })
    await new Promise<void>((resolve) => server.listen(0, resolve))
    port = (server.address() as AddressInfo).port
  })

  after(() => {
    server.close()
  })

  beforeEach(() => {
    receivedRequests = 0
    update = sinon.stub().resolves()
    sinon.stub(UserModel, 'findByPk').resolves({ update } as any)
    sinon.stub(security.authenticatedUsers, 'get').returns({ data: { id: 42 } } as any)
    res = { location: sinon.spy(), redirect: sinon.spy() }
    next = sinon.spy()
  })

  afterEach(() => {
    sinon.restore()
  })

  const upload = async (imageUrl: string) => {
    const req: any = { body: { imageUrl }, cookies: { token: 'token' }, app: { locals: {} }, socket: {} }
    await profileImageUrlUpload()(req, res, next)
    return req
  }

  const urls = () => [
    `http://127.0.0.1:${port}/image.png`,
    `http://localhost:${port}/image.png`,
    `http://[::1]:${port}/image.png`,
    `http://[::ffff:127.0.0.1]:${port}/image.png`,
    `http://2130706433:${port}/image.png`,
    `http://0.0.0.0:${port}/image.png`
  ]

  it('does not request loopback addresses', async () => {
    for (const url of urls()) {
      await upload(url)
      expect(update).to.have.been.calledWith({ profileImage: url })
    }
    expect(receivedRequests).to.equal(0)
    expect(next.called).to.equal(false)
  })

  it('does not request link-local metadata or private network addresses', async () => {
    for (const url of ['http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/a.png', 'http://192.168.1.1/a.png', 'http://[fd00::1]/a.png']) {
      await upload(url)
      expect(update).to.have.been.calledWith({ profileImage: url })
    }
    expect(update).to.not.have.been.calledWithMatch({ profileImage: sinon.match(/^\/assets/) })
  })

  it('rejects non-http(s) protocols', async () => {
    for (const url of ['file:///etc/passwd', 'ftp://example.com/a.png', 'data:image/png;base64,AAAA']) {
      await upload(url)
      expect(update).to.have.been.calledWith({ profileImage: url })
    }
    expect(update).to.not.have.been.calledWithMatch({ profileImage: sinon.match(/^\/assets/) })
  })

  it('still flags the SSRF challenge URL pattern', async () => {
    const req = await upload('http://localhost:3000/solve/challenges/server-side?key=tRy_H4rd3r_n0thIng_iS_Imp0ssibl3')
    expect(req.app.locals.abused_ssrf_bug).to.equal(true)
    expect(receivedRequests).to.equal(0)
  })
})
