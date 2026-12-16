/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { serveKeyFiles } from '../../routes/keyServer'
const expect = chai.expect
chai.use(sinonChai)

describe('keyServer', () => {
  let req: any
  let res: any
  let next: any

  beforeEach(() => {
    req = { params: { } }
    res = { sendFile: sinon.spy(), status: sinon.spy() }
    next = sinon.spy()
  })

  it('should serve the public JWT verification key from folder /encryptionkeys', () => {
    req.params.file = 'jwt.pub'

    serveKeyFiles()(req, res, next)

    expect(res.sendFile).to.have.been.calledWith(sinon.match(/encryptionkeys[/\\]jwt\.pub$/))
  })

  for (const file of ['premium.key', 'test.file', 'jwt.pub%00.md', 'jwt.pub\u0000', '..\\jwt.pub', '../../../../nice.try']) {
    it(`should refuse non-public or manipulated key file ${JSON.stringify(file)}`, () => {
      req.params.file = file

      serveKeyFiles()(req, res, next)

      expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })
  }
})
