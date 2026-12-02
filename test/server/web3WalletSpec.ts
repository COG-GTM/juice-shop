/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import * as security from '../../lib/insecurity'
import { addConnectedWallet, contractExploitListener, MAX_CONNECTED_WALLETS, removeConnectedWallet, walletsConnected } from '../../routes/web3Wallet'
const expect = chai.expect
chai.use(sinonChai)

describe('web3Wallet', () => {
  let req: any
  let res: any

  beforeEach(() => {
    walletsConnected.clear()
    res = { json: sinon.spy() }
    res.status = sinon.stub().returns(res)
  })

  it('should reject a missing wallet address with 400', async () => {
    req = { body: {}, headers: {} }

    await contractExploitListener()(req, res)

    expect(res.status).to.have.been.calledWith(400)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should reject a non-address value with 400', async () => {
    req = { body: { walletAddress: 'lalalalala' }, headers: {} }

    await contractExploitListener()(req, res)

    expect(res.status).to.have.been.calledWith(400)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should reject a non-string wallet address with 400', async () => {
    req = { body: { walletAddress: { $gt: '' } }, headers: {} }

    await contractExploitListener()(req, res)

    expect(res.status).to.have.been.calledWith(400)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should reject a valid address without a user in the token with 401', async () => {
    req = { body: { walletAddress: '0x413744D59d31AFDC2889aeE602636177805Bd7b0' }, headers: { authorization: 'Bearer ' + security.authorize({}) } }

    await contractExploitListener()(req, res)

    expect(res.status).to.have.been.calledWith(401)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should keep only the latest wallet per user', () => {
    addConnectedWallet('1', '0x' + '1'.repeat(40))
    addConnectedWallet('1', '0x' + '2'.repeat(40))
    addConnectedWallet('2', '0x' + '3'.repeat(40))

    expect(walletsConnected.size).to.equal(2)
    expect(walletsConnected.get('1')).to.equal('0x' + '2'.repeat(40))
    expect(removeConnectedWallet('0x' + '1'.repeat(40))).to.equal(false)
    expect(removeConnectedWallet('0x' + '3'.repeat(40))).to.equal(true)
    expect(walletsConnected.has('2')).to.equal(false)
  })

  it('should remove every registration of a wallet once it is matched', () => {
    addConnectedWallet('1', '0x' + '4'.repeat(40))
    addConnectedWallet('2', '0x' + '4'.repeat(40))

    expect(removeConnectedWallet('0x' + '4'.repeat(40))).to.equal(true)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should never hold more than the maximum number of connected wallets', () => {
    for (let i = 0; i < MAX_CONNECTED_WALLETS + 10; i++) {
      addConnectedWallet(String(i), '0x' + i.toString(16).padStart(40, '0'))
    }

    expect(walletsConnected.size).to.equal(MAX_CONNECTED_WALLETS)
    expect(walletsConnected.has('0')).to.equal(false)
    expect(walletsConnected.has(String(MAX_CONNECTED_WALLETS + 9))).to.equal(true)
  })
})
