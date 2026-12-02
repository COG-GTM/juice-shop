/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import i18n from 'i18n'
import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { knownPhrasesOnly } from '../../lib/knownPhrasesOnly'
const expect = chai.expect
chai.use(sinonChai)

describe('knownPhrasesOnly', () => {
  let directory: string
  const files: Record<string, string> = {
    'en.json': JSON.stringify({ 'Apple Juice': 'Apple Juice' }),
    'de_DE.json': JSON.stringify({ 'Apple Juice': 'Apfelsaft' })
  }

  before(() => {
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'i18n-'))
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(directory, name), content)
    i18n.configure({ locales: ['en', 'de_DE'], directory, defaultLocale: 'en', updateFiles: false, syncFiles: false })
  })

  after(() => {
    fs.rmSync(directory, { recursive: true, force: true })
  })

  describe('with stubbed translation', () => {
    let req: any
    let res: any
    let next: any
    let translate: sinon.SinonStub

    beforeEach(() => {
      translate = sinon.stub().callsFake((phrase: string) => `translated:${phrase}`)
      const catalog = { 'Apple Juice': 'Apfelsaft', 'Only {{quantity}} left': 'Nur {{quantity}} übrig' }
      req = { __: translate, getCatalog: () => catalog, locale: 'de_DE' }
      res = { __: translate, getCatalog: () => catalog, locals: {}, locale: 'de_DE' }
      next = sinon.spy()
      knownPhrasesOnly()(req, res, next)
    })

    it('calls next', () => {
      expect(next).to.have.been.calledWith()
    })

    it('translates phrases that exist in the catalog', () => {
      expect(req.__('Apple Juice')).to.equal('translated:Apple Juice')
      expect(res.__('Apple Juice')).to.equal('translated:Apple Juice')
    })

    it('returns unknown phrases unchanged without passing them to i18n', () => {
      expect(req.__('attacker-controlled description')).to.equal('attacker-controlled description')
      expect(res.__('attacker-controlled description')).to.equal('attacker-controlled description')
      expect(translate).to.have.callCount(0)
    })

    it('interpolates replacements in unknown phrases', () => {
      expect(res.__('You can order up to {{quantity}} items', { quantity: '5' })).to.equal('You can order up to 5 items')
    })

    it('HTML-escapes replacements like i18n does', () => {
      expect(res.__('Hello {{name}}', { name: '<b>' })).to.equal('Hello &lt;b&gt;')
    })

    it('returns unknown phrases unchanged when no catalog exists for the locale', () => {
      req.getCatalog = () => undefined
      expect(req.__('Apple Juice')).to.equal('Apple Juice')
    })

    it('returns non-string phrases unchanged without passing them to i18n', () => {
      expect(req.__(42)).to.equal(42)
      expect(req.__(null)).to.equal(null)
      expect(req.__(undefined)).to.equal(undefined)
      expect(translate).to.have.callCount(0)
    })

    it('returns unknown object-form phrases unchanged without passing them to i18n', () => {
      expect(req.__({ phrase: 'attacker-controlled', locale: 'en' })).to.equal('attacker-controlled')
      expect(translate).to.have.callCount(0)
    })

    it('does not pass phrases to i18n for unsupported or non-string locales', () => {
      req.locale = ['__proto__']
      expect(req.__('Apple Juice')).to.equal('Apple Juice')
      req.locale = '__proto__'
      expect(req.__('Apple Juice')).to.equal('Apple Juice')
      expect(res.__({ phrase: 'Apple Juice', locale: '__proto__' })).to.equal('Apple Juice')
      expect(translate).to.have.callCount(0)
    })
  })

  describe('with i18n', () => {
    const request = (locale: string) => {
      const req: any = { headers: {}, url: '/' }
      const res: any = { locals: {} }
      req.res = res
      i18n.init(req, res)
      i18n.setLocale([req, res], locale)
      knownPhrasesOnly()(req, res, () => {})
      return { req, res }
    }

    it('translates known phrases for the requested locale', () => {
      expect(request('de_DE').req.__('Apple Juice')).to.equal('Apfelsaft')
      expect(request('en').res.__('Apple Juice')).to.equal('Apple Juice')
    })

    it('honours an explicit locale in object-form phrases', () => {
      const { req } = request('en')
      expect(req.__({ phrase: 'Apple Juice', locale: 'de_DE' })).to.equal('Apfelsaft')
      expect(req.__({ phrase: 'attacker-controlled', locale: 'de_DE' })).to.equal('attacker-controlled')
      expect(Object.keys(i18n.getCatalog('de_DE'))).to.deep.equal(['Apple Juice'])
    })

    it('does not write to Object.prototype for a locale array from a JSON cookie', () => {
      const { req } = request('en')
      req.locale = ['__proto__']
      expect(req.__('de_DE')).to.equal('de_DE')
      expect(({} as Record<string, unknown>).de_DE).to.equal(undefined)
    })

    it('keeps unknown and non-string phrases out of the catalogs and locale files', () => {
      const { req, res } = request('de_DE')
      expect(req.__('attacker-controlled description')).to.equal('attacker-controlled description')
      expect(res.__('attacker-controlled description')).to.equal('attacker-controlled description')
      expect(req.__(1337)).to.equal(1337)
      expect(res.__('Line {{vulnLine}} is responsible for this vulnerability or security flaw. Select it and submit to proceed.', { vulnLine: '5' }))
        .to.equal('Line 5 is responsible for this vulnerability or security flaw. Select it and submit to proceed.')

      for (const locale of ['en', 'de_DE']) {
        expect(Object.keys(i18n.getCatalog(locale))).to.deep.equal(['Apple Juice'])
      }
      for (const [name, content] of Object.entries(files)) {
        expect(fs.readFileSync(path.join(directory, name), 'utf8')).to.equal(content)
      }
    })
  })
})
