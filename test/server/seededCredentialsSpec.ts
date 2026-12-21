/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { loadStaticUserData } from '../../data/staticData'
import { seededCredentials } from '../../data/datacreator'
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
