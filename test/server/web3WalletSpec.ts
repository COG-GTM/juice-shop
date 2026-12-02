/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import { addConnectedWallet, contractExploitListener, MAX_CONNECTED_WALLETS, walletsConnected } from '../../routes/web3Wallet'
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
    req = { body: {} }

    await contractExploitListener()(req, res)

    expect(res.status).to.have.been.calledWith(400)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should reject a non-address value with 400', async () => {
    req = { body: { walletAddress: 'lalalalala' } }

    await contractExploitListener()(req, res)

    expect(res.status).to.have.been.calledWith(400)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should reject a non-string wallet address with 400', async () => {
    req = { body: { walletAddress: { $gt: '' } } }

    await contractExploitListener()(req, res)

    expect(res.status).to.have.been.calledWith(400)
    expect(walletsConnected.size).to.equal(0)
  })

  it('should never hold more than the maximum number of connected wallets', () => {
    for (let i = 0; i < MAX_CONNECTED_WALLETS + 10; i++) {
      addConnectedWallet('0x' + i.toString(16).padStart(40, '0'))
    }

    expect(walletsConnected.size).to.equal(MAX_CONNECTED_WALLETS)
    expect(walletsConnected.has('0x' + '0'.repeat(40))).to.equal(false)
    expect(walletsConnected.has('0x' + (MAX_CONNECTED_WALLETS + 9).toString(16).padStart(40, '0'))).to.equal(true)
  })
})
