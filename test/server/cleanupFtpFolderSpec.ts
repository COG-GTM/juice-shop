/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import fs from 'node:fs'
import path from 'node:path'
import cleanupFtpFolder from '../../lib/startup/cleanupFtpFolder'
const expect = chai.expect

describe('cleanupFtpFolder', () => {
  it('removes order confirmation PDFs kept outside the FTP folder', async () => {
    const receipt = path.join('data', 'orders', 'order_cleanup-spec.pdf')
    fs.mkdirSync(path.dirname(receipt), { recursive: true })
    fs.writeFileSync(receipt, '%PDF-1.3')

    await cleanupFtpFolder()

    expect(fs.existsSync(receipt)).to.equal(false)
  })
})
