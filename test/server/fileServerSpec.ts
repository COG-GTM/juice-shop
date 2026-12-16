/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { servePublicFiles, resolveAllowlistedFile } from '../../routes/fileServer'
const expect = chai.expect
chai.use(sinonChai)

describe('fileServer', () => {
  let req: any
  let res: any
  let next: any

  beforeEach(() => {
    res = { sendFile: sinon.spy(), status: sinon.spy() }
    req = { params: {}, query: {} }
    next = sinon.spy()
  })

  it('should serve allowlisted legal.md from folder /ftp', () => {
    req.params.file = 'legal.md'

    servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.been.calledWith(sinon.match(/ftp[/\\]legal\.md$/))
  })

  for (const file of ['acquisitions.md', 'announcement_encrypted.md', 'incident-support.kdbx', 'order_ad9b-96017e7cb1ae7bf9.pdf', 'test.md', 'test.pdf', 'eastere.gg', 'package.json.bak', 'coupons_2013.md.bak', 'suspicious_errors.yml', 'encrypt.pyc']) {
    it(`should refuse non-allowlisted file ${file}`, () => {
      req.params.file = file

      servePublicFiles()(req, res, next)

      expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
      expect(res.status).to.have.been.calledWith(403)
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })
  }

  for (const file of ['eastere.gg%00.md', 'package.json.bak\u0000.md', 'legal.md%00', 'legal.md\u0000', '../legal.md', '..\\legal.md', 'quarantine/legal.md', 'legal%2emd', '']) {
    it(`should refuse manipulated file name ${JSON.stringify(file)}`, () => {
      req.params.file = file

      servePublicFiles()(req, res, next)

      expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })
  }

  it('should only resolve allowlisted names to a path inside the given folder', () => {
    expect(resolveAllowlistedFile('ftp', 'legal.md', ['legal.md'])).to.match(/ftp[/\\]legal\.md$/)
    expect(resolveAllowlistedFile('ftp', '..', ['..'])).to.equal(null)
    expect(resolveAllowlistedFile('ftp', '.', ['.'])).to.equal(null)
    expect(resolveAllowlistedFile('ftp', undefined, ['legal.md'])).to.equal(null)
  })
})
