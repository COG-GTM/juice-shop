/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import config from 'config'
import { loadStaticUserData } from '../../data/staticData'
import { createUsers, seededCredentials } from '../../data/datacreator'
import { UserModel } from '../../models/user'
import { SecurityAnswerModel } from '../../models/securityAnswer'
import { FeedbackModel } from '../../models/feedback'
import { AddressModel } from '../../models/address'
import { CardModel } from '../../models/card'
const expect = chai.expect

describe('seededCredentials', () => {
  it('replaces credentials of every admin and accounting user when training credentials are disabled', async () => {
    const privilegedUsers = (await loadStaticUserData()).filter(({ role }) => role === 'admin' || role === 'accounting')
    expect(privilegedUsers).to.not.have.lengthOf(0)
    for (const user of privilegedUsers) {
      const credentials = seededCredentials(user, false)
      expect(credentials.password).to.not.equal(user.password)
      expect(credentials.password).to.have.length.above(31)
      if (user.securityQuestion != null) expect(credentials.securityAnswer).to.not.equal(user.securityQuestion.answer)
      if (user.totpSecret) expect(credentials.totpSecret).to.not.equal(user.totpSecret)
      else expect(credentials.totpSecret).to.equal(user.totpSecret)
    }
  })

  it('generates different credentials on every call', async () => {
    const admin = (await loadStaticUserData()).find(({ key }) => key === 'timo')
    expect(seededCredentials(admin!, false)).to.not.deep.equal(seededCredentials(admin!, false))
  })

  it('keeps static credentials of customers', async () => {
    const customer = (await loadStaticUserData()).find(({ key }) => key === 'jim')
    expect(seededCredentials(customer!, false)).to.deep.equal({ password: customer!.password, totpSecret: customer!.totpSecret, securityAnswer: customer!.securityQuestion?.answer })
  })

  it('keeps static credentials of privileged users when training credentials are enabled', async () => {
    const accountant = (await loadStaticUserData()).find(({ key }) => key === 'accountant')
    expect(seededCredentials(accountant!, true)).to.deep.equal({ password: accountant!.password, totpSecret: accountant!.totpSecret, securityAnswer: accountant!.securityQuestion?.answer })
  })
})

describe('createUsers', () => {
  let userCreate: sinon.SinonStub
  let securityAnswerCreate: sinon.SinonStub

  beforeEach(() => {
    let id = 0
    userCreate = sinon.stub(UserModel, 'create').callsFake(async (values: any) => ({ ...values, id: ++id }) as any)
    securityAnswerCreate = sinon.stub(SecurityAnswerModel, 'create').resolves({} as any)
    sinon.stub(UserModel, 'destroy').resolves(0)
    sinon.stub(FeedbackModel, 'create').resolves({} as any)
    sinon.stub(AddressModel, 'create').resolves({} as any)
    sinon.stub(CardModel, 'create').resolves({} as any)
  })

  afterEach(() => {
    sinon.restore()
  })

  function stubTrainingCredentials (enabled: boolean) {
    const get = config.get.bind(config)
    sinon.stub(config, 'get').callsFake((key: string) => key === 'application.seedTrainingCredentials' ? enabled : get(key))
  }

  it('does not persist the static credentials of privileged users by default', async () => {
    stubTrainingCredentials(false)
    await createUsers()
    const users = await loadStaticUserData()
    const persisted = userCreate.getCalls().map(call => call.args[0])
    const answers = securityAnswerCreate.getCalls().map(call => call.args[0].answer)
    expect(persisted).to.have.lengthOf(users.length)
    expect(answers).to.have.lengthOf(users.filter(({ securityQuestion }) => securityQuestion != null).length)
    for (const user of users.filter(({ role }) => role === 'admin' || role === 'accounting')) {
      expect(persisted.map(({ password }) => password)).to.not.include(user.password)
      if (user.totpSecret) expect(persisted.map(({ totpSecret }) => totpSecret)).to.not.include(user.totpSecret)
      if (user.securityQuestion != null) expect(answers).to.not.include(user.securityQuestion.answer)
    }
    const jim = users.find(({ key }) => key === 'jim')!
    expect(persisted.map(({ password }) => password)).to.include(jim.password)
    expect(answers).to.include(jim.securityQuestion!.answer)
  })

  it('persists the static credentials of privileged users when training credentials are enabled', async () => {
    stubTrainingCredentials(true)
    await createUsers()
    const accountant = (await loadStaticUserData()).find(({ key }) => key === 'accountant')!
    expect(userCreate.getCalls().map(call => call.args[0].password)).to.include(accountant.password)
    expect(securityAnswerCreate.getCalls().map(call => call.args[0].answer)).to.include(accountant.securityQuestion!.answer)
  })
})
