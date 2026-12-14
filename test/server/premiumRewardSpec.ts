/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { type Challenge } from 'data/types'
import { challenges } from '../../data/datacache'
import { servePremiumContent } from '../../routes/premiumReward'
import * as security from '../../lib/insecurity'

const expect = chai.expect
chai.use(sinonChai)

describe('premiumReward', () => {
  let req: any
  let res: any
  let save: any

  beforeEach(() => {
    res = { sendFile: sinon.spy(), json: sinon.spy() }
    res.status = sinon.stub().returns(res)
    req = { headers: {} }
    save = () => ({
      then () { }
    })
  })

  it('should not serve premium content to non-deluxe users', () => {
    servePremiumContent()(req, res)

    expect(res.status).to.have.been.calledWith(403)
    expect(res.sendFile).to.have.not.been.calledWith(sinon.match.any)
  })

  it('should serve /frontend/dist/frontend/assets/private/JuiceShop_Wallpaper_1920x1080_VR.jpg to deluxe members', () => {
    req.headers.authorization = 'Bearer ' + security.authorize({ data: { email: 'ciso@juice-sh.op', role: security.roles.deluxe, deluxeToken: security.deluxeToken('ciso@juice-sh.op') } })

    servePremiumContent()(req, res)

    expect(res.sendFile).to.have.been.calledWith(sinon.match(/frontend[/\\]dist[/\\]frontend[/\\]assets[/\\]private[/\\]JuiceShop_Wallpaper_1920x1080_VR\.jpg/))
  })

  it('should serve premium content to deluxe members signed in with the token cookie', () => {
    req.cookies = { token: security.authorize({ data: { email: 'ciso@juice-sh.op', role: security.roles.deluxe, deluxeToken: security.deluxeToken('ciso@juice-sh.op') } }) }

    servePremiumContent()(req, res)

    expect(res.sendFile).to.have.been.calledWith(sinon.match(/JuiceShop_Wallpaper_1920x1080_VR\.jpg/))
  })

  it('should solve "premiumPaywallChallenge" for deluxe members', () => {
    challenges.premiumPaywallChallenge = { solved: false, save } as unknown as Challenge
    req.headers.authorization = 'Bearer ' + security.authorize({ data: { email: 'ciso@juice-sh.op', role: security.roles.deluxe, deluxeToken: security.deluxeToken('ciso@juice-sh.op') } })

    servePremiumContent()(req, res)

    expect(challenges.premiumPaywallChallenge.solved).to.equal(true)
  })
})
