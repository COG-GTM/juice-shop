/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import config from 'config'
import { oauthLogin } from '../../routes/oauthLogin'
import { login } from '../../routes/login'
import { UserModel } from '../../models/user'
import { BasketModel } from '../../models/basket'
import { OAuthAccountModel } from '../../models/oauthAccount'
import { WalletModel } from '../../models/wallet'
import * as models from '../../models/index'
const expect = chai.expect
chai.use(sinonChai)

describe('oauthLogin', () => {
  const clientId = config.get<string>('application.googleOauth.clientId')
  let req: any
  let res: any
  let fetchStub: sinon.SinonStub

  const tokenInfo = (info: Record<string, unknown>, ok = true) => ({ ok, json: async () => info })

  beforeEach(() => {
    req = { body: { accessToken: 'ACCESS_TOKEN' } }
    res = { status: sinon.stub(), send: sinon.spy(), json: sinon.spy() }
    res.status.returns(res)
    fetchStub = sinon.stub(globalThis, 'fetch')
    sinon.stub(BasketModel, 'findOrCreate').resolves([{ id: 7 }] as any)
  })

  afterEach(() => {
    sinon.restore()
  })

  it('should reject requests without an access token', async () => {
    req.body = {}
    await oauthLogin()(req, res)
    expect(res.status).to.have.been.calledWith(400)
    expect(fetchStub.called).to.equal(false)
  })

  it('should reject access tokens Google does not accept', async () => {
    fetchStub.resolves(tokenInfo({}, false))
    await oauthLogin()(req, res)
    expect(res.status).to.have.been.calledWith(401)
  })

  it('should reject access tokens issued for another OAuth client', async () => {
    fetchStub.resolves(tokenInfo({ aud: 'other-client', azp: 'other-client', sub: '1234567890', email: 'alice@example.com', email_verified: 'true', expires_in: '3599' }))
    await oauthLogin()(req, res)
    expect(res.status).to.have.been.calledWith(401)
  })

  it('should reject access tokens without a verified email', async () => {
    fetchStub.resolves(tokenInfo({ aud: clientId, sub: '1234567890', email: 'alice@example.com', email_verified: 'false', expires_in: '3599' }))
    await oauthLogin()(req, res)
    expect(res.status).to.have.been.calledWith(401)
  })

  it('should refuse a Google token without a valid expiry', async () => {
    for (const expires of [undefined, '', 'soon', '0', '-5']) {
      res.status.resetHistory()
      fetchStub.resolves(tokenInfo({ aud: clientId, sub: '1234567890', email: 'alice@example.com', email_verified: 'true', expires_in: expires }))
      await oauthLogin()(req, res)
      expect(res.status).to.have.been.calledWith(401)
    }
  })

  it('should refuse to sign into an existing password account', async () => {
    fetchStub.resolves(tokenInfo({ aud: clientId, sub: '1234567890', email: 'alice@example.com', email_verified: 'true', expires_in: '3599' }))
    sinon.stub(OAuthAccountModel, 'findOne').resolves(null)
    sinon.stub(UserModel, 'findOne').resolves({ id: 1, email: 'alice@example.com', totpSecret: '' } as any)
    await oauthLogin()(req, res)
    expect(res.status).to.have.been.calledWith(401)
    expect(res.json.called).to.equal(false)
  })

  it('should create an OAuth account with a random password and issue a session', async () => {
    fetchStub.resolves(tokenInfo({ aud: clientId, sub: '1234567890', email: 'alice@example.com', email_verified: 'true', expires_in: '3599' }))
    sinon.stub(OAuthAccountModel, 'findOne').resolves(null)
    sinon.stub(UserModel, 'findOne').resolves(null)
    const create = sinon.stub(UserModel, 'create').resolves({ id: 2, email: 'alice@example.com', totpSecret: '' } as any)
    const tx = { id: 'TX' }
    const transaction = sinon.stub(models.sequelize, 'transaction').callsFake(async (run: any) => await run(tx))
    const linkAccount = sinon.stub(OAuthAccountModel, 'create').resolves({} as any)
    const createWallet = sinon.stub(WalletModel, 'create').resolves({} as any)

    await oauthLogin()(req, res)

    const created = create.firstCall.args[0] as any
    expect(created.email).to.equal('alice@example.com')
    expect(created.password).to.match(/^[0-9a-f]{64}$/)
    expect(created.password).to.not.equal(Buffer.from('moc.elpmaxe@ecila').toString('base64'))
    expect(res.json).to.have.been.calledWithMatch({ authentication: { bid: 7, umail: 'alice@example.com' } })
    expect(fetchStub.firstCall.args[1].body).to.equal('access_token=ACCESS_TOKEN')
    expect(transaction.calledOnce).to.equal(true)
    expect(create.firstCall.args[1]).to.deep.equal({ transaction: tx })
    expect(linkAccount).to.have.been.calledWith({ UserId: 2, subject: '1234567890' }, { transaction: tx })
    expect(createWallet).to.have.been.calledWith({ UserId: 2 }, { transaction: tx })
  })

  it('should sign returning users in by their Google subject', async () => {
    fetchStub.resolves(tokenInfo({ aud: clientId, sub: '1234567890', email: 'alice@example.com', email_verified: 'true', expires_in: '3599' }))
    sinon.stub(OAuthAccountModel, 'findOne').resolves({ UserId: 2 } as any)
    sinon.stub(UserModel, 'findByPk').resolves({ id: 2, email: 'alice@example.com', totpSecret: '' } as any)
    const create = sinon.stub(UserModel, 'create')
    await oauthLogin()(req, res)
    expect(create.called).to.equal(false)
    expect(res.json).to.have.been.calledWithMatch({ authentication: { bid: 7, umail: 'alice@example.com' } })
  })

  it('should refuse a different Google identity that now holds the email of a linked account', async () => {
    fetchStub.resolves(tokenInfo({ aud: clientId, sub: 'NEW_HOLDER', email: 'alice@example.com', email_verified: 'true', expires_in: '3599' }))
    sinon.stub(OAuthAccountModel, 'findOne').resolves(null)
    sinon.stub(UserModel, 'findOne').resolves({ id: 2, email: 'alice@example.com', totpSecret: '' } as any)
    await oauthLogin()(req, res)
    expect(res.status).to.have.been.calledWith(401)
    expect(res.json.called).to.equal(false)
  })

  it('should require the second factor for OAuth accounts with 2FA enabled', async () => {
    fetchStub.resolves(tokenInfo({ aud: clientId, sub: '1234567890', email: 'alice@example.com', email_verified: 'true', expires_in: '3599' }))
    sinon.stub(OAuthAccountModel, 'findOne').resolves({ UserId: 2 } as any)
    sinon.stub(UserModel, 'findByPk').resolves({ id: 2, email: 'alice@example.com', totpSecret: 'SECRET' } as any)
    await oauthLogin()(req, res)
    expect(res.status).to.have.been.calledWith(401)
    expect(res.json).to.have.been.calledWithMatch({ status: 'totp_token_required' })
  })

  it('should refuse password login for a Google-linked account even with the matching password', async () => {
    const password = Buffer.from('moc.elpmaxe@ecila').toString('base64')
    req = { body: { email: 'alice@example.com', password }, headers: {} }
    res.__ = (message: string) => message
    sinon.stub(models.sequelize, 'query').resolves({ id: 2, email: 'alice@example.com', totpSecret: '' } as any)
    const count = sinon.stub(OAuthAccountModel, 'count').resolves(1)
    const next = sinon.spy()
    login()(req, res, next)
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(count).to.have.been.calledWith({ where: { UserId: 2 } })
    expect(res.status).to.have.been.calledWith(401)
    expect(res.send).to.have.been.calledWith('Invalid email or password.')
    expect(res.json.called).to.equal(false)
    expect(next.called).to.equal(false)
  })
})
