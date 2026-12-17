/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import config from 'config'
import { legacyOAuthPassword, oauthLogin, rejectLegacyOAuthPassword } from '../../routes/oauthLogin'
import { UserModel } from '../../models/user'
import { WalletModel } from '../../models/wallet'
import { BasketModel } from '../../models/basket'
import { authenticatedUsers, decode } from '../../lib/insecurity'

const expect = chai.expect
chai.use(sinonChai)

describe('oauthLogin', () => {
  let req: any
  let res: any
  let next: any
  let fetchStub: sinon.SinonStub

  beforeEach(() => {
    req = { body: { accessToken: 'TOKEN' } }
    res = { status: sinon.stub().returnsThis(), send: sinon.spy(), json: sinon.spy(), __: (s: string) => s }
    next = sinon.spy()
    fetchStub = sinon.stub(global, 'fetch')
  })

  afterEach(() => {
    sinon.restore()
  })

  function tokenInfo (info: Record<string, unknown>, ok = true) {
    fetchStub.resolves({ ok, json: async () => info } as unknown as Response)
  }

  it('rejects a request without an access token', async () => {
    req.body = { email: 'victim@gmail.com' }
    await oauthLogin()(req, res, next)
    expect(res.status).to.have.been.calledWith(401)
    expect(fetchStub.called).to.equal(false)
  })

  it('rejects an access token Google does not accept', async () => {
    tokenInfo({ error: 'invalid_token' }, false)
    await oauthLogin()(req, res, next)
    expect(res.status).to.have.been.calledWith(401)
  })

  it('rejects an access token issued to another client', async () => {
    tokenInfo({ aud: 'other-client', email: 'victim@gmail.com', email_verified: 'true', expires_in: '3599' })
    await oauthLogin()(req, res, next)
    expect(res.status).to.have.been.calledWith(401)
  })

  it('rejects an expired access token', async () => {
    tokenInfo({ aud: config.get<string>('application.googleOauth.clientId'), email: 'victim@gmail.com', email_verified: 'true', expires_in: '0' })
    await oauthLogin()(req, res, next)
    expect(res.status).to.have.been.calledWith(401)
  })

  it('rejects an unverified email address', async () => {
    tokenInfo({ aud: config.get<string>('application.googleOauth.clientId'), email: 'victim@gmail.com', email_verified: 'false', expires_in: '3599' })
    await oauthLogin()(req, res, next)
    expect(res.status).to.have.been.calledWith(401)
  })

  it('verifies the token with Google before looking up the user', async () => {
    tokenInfo({ aud: config.get<string>('application.googleOauth.clientId'), email: 'victim@gmail.com', email_verified: 'true', expires_in: '3599' })
    const findOrCreate = sinon.stub(UserModel, 'findOrCreate').rejects(new Error('stop'))
    await oauthLogin()(req, res, next)
    expect(fetchStub.firstCall.args[0]).to.equal('https://oauth2.googleapis.com/tokeninfo')
    const init = fetchStub.firstCall.args[1]
    expect(init.method).to.equal('POST')
    expect(init.body.toString()).to.equal('access_token=TOKEN')
    expect(findOrCreate.callCount).to.equal(1)
    const options: any = findOrCreate.firstCall.args[0]
    expect(options.where).to.deep.equal({ email: 'victim@gmail.com' })
    expect(options.defaults.password).not.to.equal(legacyOAuthPassword('victim@gmail.com'))
    expect(options.defaults.password).to.have.length(64)
  })

  it('issues a session token and creates a wallet for the verified Google user', async () => {
    tokenInfo({ aud: config.get<string>('application.googleOauth.clientId'), email: 'victim@gmail.com', email_verified: 'true', expires_in: '3599' })
    sinon.stub(UserModel, 'findOrCreate').resolves([{ get: () => ({ id: 42, email: 'victim@gmail.com', totpSecret: '' }) }] as any)
    const walletFindOrCreate = sinon.stub(WalletModel, 'findOrCreate').resolves([{}] as any)
    sinon.stub(BasketModel, 'findOrCreate').resolves([{ id: 7 }] as any)
    const storeSession = sinon.stub(authenticatedUsers, 'put')
    await oauthLogin()(req, res, next)
    expect(walletFindOrCreate.callCount).to.equal(1)
    expect((walletFindOrCreate.firstCall.args[0] as any).where).to.deep.equal({ UserId: 42 })
    expect(res.json.firstCall.args[0].authentication.bid).to.equal(7)
    const { token } = res.json.firstCall.args[0].authentication
    expect(token).to.be.a('string').and.have.length.greaterThan(0)
    expect(decode(token).data).to.include({ id: 42, email: 'victim@gmail.com' })
    expect(storeSession).to.have.been.calledWith(token)
  })

  it('requires a second factor before issuing a session token for a user with 2FA', async () => {
    tokenInfo({ aud: config.get<string>('application.googleOauth.clientId'), email: 'victim@gmail.com', email_verified: 'true', expires_in: '3599' })
    const user = { id: 42, email: 'victim@gmail.com', totpSecret: 'test-secret' }
    sinon.stub(UserModel, 'findOrCreate').resolves([{ get: () => user } as unknown as UserModel, false])
    sinon.stub(WalletModel, 'findOrCreate').resolves([{} as WalletModel, false])
    const findBasket = sinon.stub(BasketModel, 'findOrCreate')
    const storeSession = sinon.stub(authenticatedUsers, 'put')

    await oauthLogin()(req, res, next)

    expect(res.status).to.have.been.calledWith(401)
    const { status, data } = res.json.firstCall.args[0]
    expect(status).to.equal('totp_token_required')
    expect(decode(data.tmpToken)).to.include({ userId: user.id, type: 'password_valid_needs_second_factor_token' })
    expect(findBasket.called).to.equal(false)
    expect(storeSession.called).to.equal(false)
  })
})

describe('rejectLegacyOAuthPassword', () => {
  let res: any
  let next: any

  beforeEach(() => {
    res = { status: sinon.stub().returnsThis(), send: sinon.spy(), __: (s: string) => s }
    next = sinon.spy()
  })

  it('rejects the base64-encoded reversed email as password', () => {
    rejectLegacyOAuthPassword()({ body: { email: 'bjoern.kimminich@gmail.com', password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' } } as any, res, next)
    expect(res.status).to.have.been.calledWith(401)
    expect(next.called).to.equal(false)
  })

  it('rejects the derived password when the email is sent as an array', () => {
    rejectLegacyOAuthPassword()({ body: { email: ['bjoern.kimminich@gmail.com'], password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' } } as any, res, next)
    expect(res.status).to.have.been.calledWith(401)
    expect(next.called).to.equal(false)
  })

  it('passes other credentials on to the login handler', () => {
    rejectLegacyOAuthPassword()({ body: { email: 'bjoern.kimminich@gmail.com', password: 'something else' } } as any, res, next)
    expect(next.callCount).to.equal(1)
  })
})
