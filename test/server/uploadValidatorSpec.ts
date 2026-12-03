/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { validateUpload, getFileExtension, defaultUploadPolicy, MAX_UPLOAD_SIZE, ALLOWED_UPLOAD_TYPES, type UploadPolicy } from '../../lib/uploadValidator'

const expect = chai.expect

describe('uploadValidator', () => {
  describe('getFileExtension', () => {
    it('returns the lowercased last extension', () => {
      expect(getFileExtension('Complaint.PDF')).to.equal('pdf')
      expect(getFileExtension('archive.tar.zip')).to.equal('zip')
    })

    it('returns empty string when there is no extension', () => {
      expect(getFileExtension('README')).to.equal('')
      expect(getFileExtension('.yml')).to.equal('')
    })
  })

  describe('default policy', () => {
    it('allows exactly pdf, xml, zip, yml and yaml', () => {
      expect(Object.keys(ALLOWED_UPLOAD_TYPES)).to.have.members(['pdf', 'xml', 'zip', 'yml', 'yaml'])
    })

    it('uses the 100000 byte size limit', () => {
      expect(MAX_UPLOAD_SIZE).to.equal(100000)
      expect(defaultUploadPolicy.maxSize).to.equal(MAX_UPLOAD_SIZE)
    })
  })

  describe('validateUpload', () => {
    const accepted = [
      { originalname: 'complaint.pdf', mimetype: 'application/pdf' },
      { originalname: 'complaint.xml', mimetype: 'application/xml' },
      { originalname: 'complaint.xml', mimetype: 'text/xml' },
      { originalname: 'complaint.zip', mimetype: 'application/zip' },
      { originalname: 'complaint.zip', mimetype: 'application/x-zip-compressed' },
      { originalname: 'complaint.yml', mimetype: 'application/x-yaml' },
      { originalname: 'complaint.YAML', mimetype: 'text/yaml' },
      { originalname: 'complaint.xml', mimetype: 'Text/XML; charset=utf-8' }
    ]
    accepted.forEach(({ originalname, mimetype }) => {
      it(`accepts ${originalname} as ${mimetype}`, () => {
        const result = validateUpload({ originalname, mimetype, size: 1000 })
        expect(result).to.deep.equal({ valid: true, extension: getFileExtension(originalname) })
      })
    })

    it('rejects a missing file', () => {
      expect(validateUpload(undefined)).to.include({ valid: false, reason: 'missing' })
      expect(validateUpload(null)).to.include({ valid: false, reason: 'missing' })
      expect(validateUpload({ originalname: '', mimetype: 'application/pdf', size: 1 })).to.include({ valid: false, reason: 'missing' })
    })

    it('accepts a file of exactly the maximum size', () => {
      expect(validateUpload({ originalname: 'a.pdf', mimetype: 'application/pdf', size: MAX_UPLOAD_SIZE })).to.include({ valid: true })
    })

    it('rejects a file exceeding the maximum size', () => {
      expect(validateUpload({ originalname: 'a.pdf', mimetype: 'application/pdf', size: MAX_UPLOAD_SIZE + 1 })).to.include({ valid: false, reason: 'size' })
    })

    it('rejects invalid sizes', () => {
      expect(validateUpload({ originalname: 'a.pdf', mimetype: 'application/pdf', size: -1 })).to.include({ valid: false, reason: 'size' })
      expect(validateUpload({ originalname: 'a.pdf', mimetype: 'application/pdf', size: NaN })).to.include({ valid: false, reason: 'size' })
    })

    const disallowedNames = ['malware.exe', 'shell.php', 'README', 'archive.zip.exe', 'complaint.pdf.', 'constructor', 'x.constructor', 'x.__proto__', 'x.tostring']
    disallowedNames.forEach(originalname => {
      it(`rejects disallowed file name ${originalname}`, () => {
        expect(validateUpload({ originalname, mimetype: 'application/pdf', size: 1 })).to.include({ valid: false, reason: 'extension' })
      })
    })

    it('rejects a MIME type that does not match the extension', () => {
      expect(validateUpload({ originalname: 'complaint.pdf', mimetype: 'application/xml', size: 1 })).to.include({ valid: false, reason: 'mimetype' })
      expect(validateUpload({ originalname: 'complaint.zip', mimetype: 'application/x-msdownload', size: 1 })).to.include({ valid: false, reason: 'mimetype' })
    })

    it('rejects a missing MIME type', () => {
      expect(validateUpload({ originalname: 'complaint.pdf', size: 1 })).to.include({ valid: false, reason: 'mimetype' })
    })

    it('checks size before type', () => {
      expect(validateUpload({ originalname: 'malware.exe', mimetype: 'application/x-msdownload', size: MAX_UPLOAD_SIZE + 1 })).to.include({ reason: 'size' })
    })

    it('returns a human-readable message on rejection', () => {
      const result = validateUpload({ originalname: 'malware.exe', mimetype: 'application/pdf', size: 1 })
      expect(result.valid).to.equal(false)
      if (!result.valid) expect(result.message).to.equal('File type is not allowed (allowed: pdf, xml, zip, yml, yaml)')
    })

    it('supports a custom policy', () => {
      const policy: UploadPolicy = { allowedTypes: { png: ['image/png'] }, maxSize: 10 }
      expect(validateUpload({ originalname: 'avatar.png', mimetype: 'image/png', size: 10 }, policy)).to.include({ valid: true })
      expect(validateUpload({ originalname: 'avatar.png', mimetype: 'image/png', size: 11 }, policy)).to.include({ reason: 'size' })
      expect(validateUpload({ originalname: 'complaint.pdf', mimetype: 'application/pdf', size: 1 }, policy)).to.include({ reason: 'extension' })
    })
  })
})
