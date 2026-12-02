/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { serveJwtPublicKey } from '../../routes/keyServer'
const expect = chai.expect
chai.use(sinonChai)

describe('keyServer', () => {
  let req: any
  let res: any

  beforeEach(() => {
    req = { params: { } }
    res = { sendFile: sinon.spy(), status: sinon.spy() }
  })

  it('should serve the JWT public key from folder /encryptionkeys', () => {
    serveJwtPublicKey()(req, res)

    expect(res.sendFile).to.have.been.calledOnceWith(sinon.match(/encryptionkeys[/\\]jwt\.pub$/))
  })

  it('should ignore any requested file name and only serve the JWT public key', () => {
    req.params.file = 'premium.key'

    serveJwtPublicKey()(req, res)

    expect(res.sendFile).to.have.been.calledOnceWith(sinon.match(/encryptionkeys[/\\]jwt\.pub$/))
  })
})
