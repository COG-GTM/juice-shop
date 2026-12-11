/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { servePublicFiles } from '../../routes/fileServer'
import * as security from '../../lib/insecurity'
import * as db from '../../data/mongodb'
const expect = chai.expect
chai.use(sinonChai)

describe('fileServer', () => {
  let req: any
  let res: any
  let next: any

  beforeEach(() => {
    res = { sendFile: sinon.spy(), status: sinon.spy() }
    req = { params: {}, query: {}, headers: {}, cookies: {} }
    next = sinon.spy()
  })

  afterEach(() => {
    sinon.restore()
  })

  it('should serve the public legal notice from folder /ftp', async () => {
    req.params.file = 'legal.md'

    await servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.been.calledWith('legal.md', sinon.match({ root: sinon.match(/ftp$/) }))
  })

  it('should not serve internal documents from folder /ftp', async () => {
    req.params.file = 'acquisitions.md'

    await servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
    expect(res.status).to.have.been.calledWith(403)
  })

  it('should raise error for slashes in filename', async () => {
    req.params.file = '../../../../nice.try'

    await servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
    expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
  })

  it('should not serve files requested with a Poison Null Byte attack', async () => {
    req.params.file = 'eastere.gg%00.md'

    await servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
    expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
  })

  it('should serve an order confirmation to the customer who placed the order', async () => {
    req.params.file = 'order_1234-0123456789abcdef.pdf'
    req.headers.authorization = 'Bearer token'
    sinon.stub(security.authenticatedUsers, 'get').returns({ data: { email: 'jim@juice-sh.op' } } as any)
    sinon.stub(db.ordersCollection, 'findOne').resolves({ email: 'j*m@j**c*-sh.*p' })

    await servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.been.calledWith('order_1234-0123456789abcdef.pdf', sinon.match({ root: sinon.match(/ftp$/) }))
  })

  it('should not serve an order confirmation to another customer', async () => {
    req.params.file = 'order_1234-0123456789abcdef.pdf'
    req.headers.authorization = 'Bearer token'
    sinon.stub(security.authenticatedUsers, 'get').returns({ data: { email: 'bender@juice-sh.op' } } as any)
    sinon.stub(db.ordersCollection, 'findOne').resolves({ email: 'j*m@j**c*-sh.*p' })

    await servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
    expect(res.status).to.have.been.calledWith(403)
  })
})
