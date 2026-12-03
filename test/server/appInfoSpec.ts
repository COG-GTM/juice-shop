/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import config from 'config'
import chai from 'chai'
import sinonChai from 'sinon-chai'

import { version } from '../../package.json'
import { appInfo } from '../../routes/appInfo'

const expect = chai.expect
chai.use(sinonChai)

describe('appInfo', () => {
  let res: any
  let configStub: sinon.SinonStub
  const originalNodeEnv = process.env.NODE_ENV

  beforeEach(() => {
    res = { json: sinon.spy() }
    configStub = sinon.stub(config, 'get')
    configStub.withArgs('application.name').returns('My Juice Shop')
  })

  afterEach(() => {
    configStub.restore()
    if (originalNodeEnv === undefined) {
      delete process.env.NODE_ENV
    } else {
      process.env.NODE_ENV = originalNodeEnv
    }
  })

  it('should return name, version and environment', () => {
    configStub.withArgs('application.showVersionNumber').returns(true)
    process.env.NODE_ENV = 'production'

    appInfo()({} as any, res)
    expect(res.json).to.have.been.calledWith({ name: 'My Juice Shop', version, environment: 'production' })
  })

  it('should return empty version when showVersionNumber is disabled', () => {
    configStub.withArgs('application.showVersionNumber').returns(false)
    process.env.NODE_ENV = 'ctf'

    appInfo()({} as any, res)
    expect(res.json).to.have.been.calledWith({ name: 'My Juice Shop', version: '', environment: 'ctf' })
  })

  it('should return empty environment when NODE_ENV is unset', () => {
    configStub.withArgs('application.showVersionNumber').returns(true)
    delete process.env.NODE_ENV

    appInfo()({} as any, res)
    expect(res.json).to.have.been.calledWith({ name: 'My Juice Shop', version, environment: '' })
  })
})
