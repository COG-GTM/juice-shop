/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { servePublicFiles } from '../../routes/fileServer'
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

  it('should serve legal.md from folder /ftp', () => {
    req.params.file = 'legal.md'

    servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.been.calledWith(sinon.match(/ftp[/\\]legal\.md/))
  })

  it('should serve order confirmation PDFs from folder /ftp', () => {
    req.params.file = 'order_5267-0123456789abcdef.pdf'

    servePublicFiles()(req, res, next)

    expect(res.sendFile).to.have.been.calledWith(sinon.match(/ftp[/\\]order_5267-0123456789abcdef\.pdf/))
  })

  for (const file of ['acquisitions.md', 'announcement_encrypted.md', 'incident-support.kdbx', 'eastere.gg', 'test.pdf', 'test.md',
    'eastere.gg%00.md', 'package.json.bak%00.md', 'coupons_2013.md.bak%00.md', 'suspicious_errors.yml%00.md', 'encrypt.pyc%00.pdf',
    '../../../../nice.try', 'legal.md/../acquisitions.md']) {
    it(`should not serve ${file}`, () => {
      req.params.file = file

      servePublicFiles()(req, res, next)

      expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
      expect(res.status).to.have.been.calledWith(404)
      expect(next).to.have.been.calledWith(sinon.match.instanceOf(Error))
    })
  }
})
