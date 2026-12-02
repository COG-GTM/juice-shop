/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { knownPhrasesOnly } from '../../lib/knownPhrasesOnly'
const expect = chai.expect
chai.use(sinonChai)

describe('knownPhrasesOnly', () => {
  let req: any
  let res: any
  let next: any
  let translate: sinon.SinonStub

  beforeEach(() => {
    translate = sinon.stub().callsFake((phrase: string) => `translated:${phrase}`)
    const catalog = { 'Apple Juice': 'Apfelsaft', 'Only {{quantity}} left': 'Nur {{quantity}} übrig' }
    req = { __: translate, getCatalog: () => catalog }
    res = { __: translate, getCatalog: () => catalog, locals: {} }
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

  it('returns unknown phrases unchanged when no catalog exists for the locale', () => {
    req.getCatalog = () => undefined
    expect(req.__('Apple Juice')).to.equal('Apple Juice')
  })
})
