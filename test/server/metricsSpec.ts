/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { fileTypeLabel } from '../../routes/metrics'

const expect = chai.expect

describe('metrics', () => {
  describe('fileTypeLabel', () => {
    it('keeps known upload file types', () => {
      expect(fileTypeLabel('application/pdf')).to.equal('application/pdf')
      expect(fileTypeLabel('image/png')).to.equal('image/png')
      expect(fileTypeLabel('image/jpg')).to.equal('image/jpg')
      expect(fileTypeLabel('multipart/x-zip')).to.equal('multipart/x-zip')
      expect(fileTypeLabel('image/avif')).to.equal('image/avif')
    })

    it('normalizes case and strips parameters', () => {
      expect(fileTypeLabel('Application/PDF; charset=utf-8')).to.equal('application/pdf')
    })

    it('maps unknown or missing file types to "other"', () => {
      expect(fileTypeLabel('x/a1')).to.equal('other')
      expect(fileTypeLabel('')).to.equal('other')
      expect(fileTypeLabel(undefined)).to.equal('other')
    })

    it('never yields more labels than the allow-list for arbitrary input', () => {
      const labels = new Set<string>()
      for (let i = 0; i < 1000; i++) {
        labels.add(fileTypeLabel(`x/a${i}`))
      }
      expect([...labels]).to.deep.equal(['other'])
    })
  })
})
