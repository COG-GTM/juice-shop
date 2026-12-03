/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { isBlockedAddress } from '../../routes/profileImageUrlUpload'

const expect = chai.expect

describe('profileImageUrlUpload', () => {
  describe('isBlockedAddress', () => {
    for (const address of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', '::1', '::', '::ffff:127.0.0.1', '::ffff:7f00:1', 'fe80::1', 'fd00::1', 'ff02::1', 'not-an-ip']) {
      it(`blocks ${address}`, () => {
        expect(isBlockedAddress(address)).to.equal(true)
      })
    }

    for (const address of ['8.8.8.8', '93.184.216.34', '2606:4700:4700::1111']) {
      it(`allows ${address}`, () => {
        expect(isBlockedAddress(address)).to.equal(false)
      })
    }
  })
})
