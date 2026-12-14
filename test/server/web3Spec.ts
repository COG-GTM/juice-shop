/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import logger from '../../lib/logger'
import { challenges } from '../../data/datacache'
import { type Challenge } from '../../data/types'
import { checkKeys, nftUnlocked } from '../../routes/checkKeys'
const expect = chai.expect
chai.use(sinonChai)

const genericError = { success: false, message: 'Internal server error' }
const retryDelayMs = 30000

class FakeProvider {
  static instances: FakeProvider[] = []
  static failWith: Error | undefined
  websocket: any = { close: sinon.stub() }
  destroy = sinon.stub().resolves()
  getNetwork = sinon.stub().resolves({})
  constructor (public url: string) {
    if (FakeProvider.failWith) throw FakeProvider.failWith
    FakeProvider.instances.push(this)
  }
}

class FakeContract {
  static handlers: Record<string, (address: string) => void> = {}
  static failWith: Error | undefined
  async on (event: string, handler: (address: string) => void) {
    FakeContract.handlers[event] = handler
    if (FakeContract.failWith) throw FakeContract.failWith
  }
}

function loadFreshRoute (routePath: string) {
  delete require.cache[require.resolve(routePath)]
  return require(routePath)
}

function addressFor (index: number) {
  return '0x' + (index + 1).toString(16).padStart(40, '0')
}

describe('web3', () => {
  let req: any
  let res: any
  let ethers: any
  let fakeEthers: any
  let clock: sinon.SinonFakeTimers

  before(async () => {
    ethers = await import('ethers')
    fakeEthers = { ...ethers, WebSocketProvider: FakeProvider, Contract: FakeContract }
  })

  beforeEach(() => {
    req = { body: {} }
    res = { status: sinon.stub().returnsThis(), json: sinon.stub() }
    FakeProvider.instances = []
    FakeProvider.failWith = undefined
    FakeContract.handlers = {}
    FakeContract.failWith = undefined
    sinon.stub(logger, 'error')
    clock = sinon.useFakeTimers({ now: Date.now(), toFake: ['Date'] })
  })

  afterEach(() => {
    sinon.restore()
    clock.restore()
  })

  describe('checkKeys', () => {
    it('does not keep a wallet seed phrase in the route source', () => {
      const source = fs.readFileSync(path.resolve(__dirname, '../../routes/checkKeys.ts'), 'utf8')

      expect(source).to.not.match(/['"`](?:[a-z]+ ){11}[a-z]+['"`]/)
    })

    it('accepts the private key derived from the seed phrase published in the shop data', async function () {
      const usersYml = fs.readFileSync(path.resolve(__dirname, '../../data/static/users.yml'), 'utf8')
      const phrase = /"((?:[a-z]+ ){11}[a-z]+)"/.exec(usersYml)?.[1]
      if (phrase === undefined) this.skip()
      req.body.privateKey = ethers.HDNodeWallet.fromPhrase(phrase).privateKey

      await checkKeys()(req, res)

      expect(res.status).to.have.been.calledWith(200)
      expect(res.json).to.have.been.calledWith(sinon.match({ success: true, message: 'Challenge successfully solved' }))
    })

    it('recognizes the wallet address and public key as wrong answers', async () => {
      req.body.privateKey = '0x8343d2eb2B13A2495De435a1b15e85b98115Ce05'
      await checkKeys()(req, res)
      expect(res.json).to.have.been.calledWith(sinon.match({ message: 'Looks like you entered the public address of my ethereum wallet!' }))

      req.body.privateKey = '0x02c7a2a93289c9fbda5990bac6596993e9bb0a8d3f178175a80b7cfd983983f506'
      await checkKeys()(req, res)
      expect(res.json).to.have.been.calledWith(sinon.match({ message: 'Looks like you entered the public key of my ethereum wallet!' }))
    })

    it('does not return internal error details', async () => {
      req.body = undefined

      await checkKeys()(req, res)

      expect(res.status).to.have.been.calledWith(500)
      expect(res.json).to.have.been.calledOnceWithExactly(genericError)
    })

    it('does not return internal error details from the unlock status route', () => {
      const original = challenges.nftUnlockChallenge
      challenges.nftUnlockChallenge = undefined as unknown as Challenge
      try {
        nftUnlocked()(req, res)
      } finally {
        challenges.nftUnlockChallenge = original
      }

      expect(res.status).to.have.been.calledWith(500)
      expect(res.json).to.have.been.calledOnceWithExactly(genericError)
    })
  })

  describe('nftMint', () => {
    let route: any

    beforeEach(() => {
      route = loadFreshRoute('../../routes/nftMint')
      sinon.stub(route.ethersLoader, 'load').resolves(fakeEthers)
    })

    it('opens a single provider connection for concurrent first requests', async () => {
      await Promise.all(Array.from({ length: 10 }, async () => { await route.nftMintListener()(req, res) }))

      expect(FakeProvider.instances).to.have.lengthOf(1)
      expect(res.status).to.always.have.been.calledWith(200)
    })

    it('closes a failed provider connection and waits before reconnecting', async () => {
      await route.nftMintListener()(req, res)
      FakeProvider.instances[0].websocket.onerror(new Error('connection refused'))

      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)

      for (let i = 0; i < 5; i++) await route.nftMintListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(1)
      expect(res.status).to.have.been.calledWith(503)

      clock.tick(retryDelayMs + 1)
      await route.nftMintListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(2)
      expect(res.status.lastCall).to.have.been.calledWith(200)
    })

    it('retries after the listener fails before a provider connection exists', async () => {
      route.ethersLoader.load.onFirstCall().rejects(new Error('module load failed'))

      await route.nftMintListener()(req, res)
      expect(res.status.lastCall).to.have.been.calledWith(500)

      clock.tick(retryDelayMs + 1)
      await route.nftMintListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(1)
      expect(res.status.lastCall).to.have.been.calledWith(200)
    })

    it('handles a failed event subscription by closing the provider and backing off', async () => {
      FakeContract.failWith = new Error('provider destroyed; cancelled request')

      await route.nftMintListener()(req, res)

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
      await route.nftMintListener()(req, res)
      expect(res.status.lastCall).to.have.been.calledWith(503)
    })

    it('does not report success before the provider connection is established', async () => {
      route.ethersLoader.load.resolves({ ...fakeEthers, WebSocketProvider: class extends FakeProvider { getNetwork = sinon.stub().returns(new Promise(() => {})) } })

      const pending = route.nftMintListener()(req, res)
      await new Promise(resolve => setImmediate(resolve))
      expect(res.status).to.have.callCount(0)
      FakeProvider.instances[0].websocket.onerror(new Error('connection refused'))
      await pending

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
    })

    it('recovers when the socket closes before the provider connection is established', async () => {
      route.ethersLoader.load.resolves({ ...fakeEthers, WebSocketProvider: class extends FakeProvider { getNetwork = sinon.stub().returns(new Promise(() => {})) } })

      const pending = route.nftMintListener()(req, res)
      await new Promise(resolve => setImmediate(resolve))
      FakeProvider.instances[0].websocket.onclose()
      await pending

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)

      route.ethersLoader.load.resolves(fakeEthers)
      clock.tick(retryDelayMs + 1)
      await route.nftMintListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(2)
      expect(res.status.lastCall).to.have.been.calledWith(200)
    })

    it('gives up on a provider connection that never answers', async () => {
      clock.restore()
      clock = sinon.useFakeTimers({ now: Date.now(), toFake: ['Date', 'setTimeout', 'clearTimeout'] })
      route.ethersLoader.load.resolves({ ...fakeEthers, WebSocketProvider: class extends FakeProvider { getNetwork = sinon.stub().returns(new Promise(() => {})) } })

      const pending = route.nftMintListener()(req, res)
      await new Promise(resolve => setImmediate(resolve))
      clock.tick(10001)
      await pending

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
    })

    it('closes the socket of a failed provider instead of destroying it with requests still queued', async () => {
      await route.nftMintListener()(req, res)
      FakeProvider.instances[0].websocket.onerror(new Error('connection refused'))

      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
      expect(FakeProvider.instances[0].destroy.callCount).to.equal(0)
    })

    it('does not leave an unhandled rejection when a real provider fails to connect', async () => {
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      const mochaListeners = process.listeners('unhandledRejection')
      process.removeAllListeners('unhandledRejection')
      process.on('unhandledRejection', onUnhandled)
      try {
        route.ethersLoader.load.resolves({ ...ethers, WebSocketProvider: class extends ethers.WebSocketProvider { constructor () { super('ws://127.0.0.1:1') } } })
        await route.nftMintListener()(req, res)
        await new Promise(resolve => setTimeout(resolve, 200))
      } finally {
        process.removeListener('unhandledRejection', onUnhandled)
        mochaListeners.forEach(listener => process.on('unhandledRejection', listener))
      }

      expect(unhandled).to.have.lengthOf(0)
      expect(res.status).to.have.been.calledOnceWith(500)
    })

    it('does not return internal error details when the listener cannot be created', async () => {
      FakeProvider.failWith = new Error('connect failed for wss://provider.example/v2/some-key')

      await route.nftMintListener()(req, res)

      expect(res.status).to.have.been.calledWith(500)
      expect(res.json).to.have.been.calledOnceWithExactly(genericError)
    })

    it('does not return internal error details from the verify route', async () => {
      req.body = undefined

      await route.walletNFTVerify()(req, res)

      expect(res.status).to.have.been.calledWith(500)
      expect(res.json).to.have.been.calledOnceWithExactly(genericError)
    })

    it('keeps only a bounded number of minted addresses', async () => {
      challenges.nftMintChallenge = { solved: false, save: () => ({ then () {} }) } as unknown as Challenge
      await route.nftMintListener()(req, res)
      for (let i = 0; i <= 1000; i++) FakeContract.handlers.NFTMinted(ethers.getAddress(addressFor(i)))

      req.body.walletAddress = addressFor(0)
      await route.walletNFTVerify()(req, res)
      expect(res.json.lastCall).to.have.been.calledWith(sinon.match({ success: false }))

      req.body.walletAddress = addressFor(1000)
      await route.walletNFTVerify()(req, res)
      expect(res.json.lastCall).to.have.been.calledWith(sinon.match({ success: true }))
    })

    it('does not evict another address when a tracked address mints again', async () => {
      challenges.nftMintChallenge = { solved: false, save: () => ({ then () {} }) } as unknown as Challenge
      await route.nftMintListener()(req, res)
      for (let i = 0; i < 1000; i++) FakeContract.handlers.NFTMinted(ethers.getAddress(addressFor(i)))
      FakeContract.handlers.NFTMinted(ethers.getAddress(addressFor(500)))

      req.body.walletAddress = addressFor(0)
      await route.walletNFTVerify()(req, res)
      expect(res.json.lastCall).to.have.been.calledWith(sinon.match({ success: true }))
    })
  })

  describe('web3Wallet', () => {
    let route: any

    beforeEach(() => {
      route = loadFreshRoute('../../routes/web3Wallet')
      sinon.stub(route.ethersLoader, 'load').resolves(fakeEthers)
    })

    it('rejects values that are not wallet addresses', async () => {
      req.body.walletAddress = 'x'.repeat(10000)

      await route.contractExploitListener()(req, res)

      expect(res.status).to.have.been.calledWith(400)
    })

    it('rejects requests without a body', async () => {
      req.body = undefined

      await route.contractExploitListener()(req, res)

      expect(res.status).to.have.been.calledWith(400)
    })

    it('opens a single provider connection for concurrent first requests', async () => {
      req.body.walletAddress = addressFor(0)

      await Promise.all(Array.from({ length: 10 }, async () => { await route.contractExploitListener()(req, res) }))

      expect(FakeProvider.instances).to.have.lengthOf(1)
      expect(res.status).to.always.have.been.calledWith(200)
    })

    it('closes a failed provider connection and waits before reconnecting', async () => {
      req.body.walletAddress = addressFor(0)
      await route.contractExploitListener()(req, res)
      FakeProvider.instances[0].websocket.onerror(new Error('connection refused'))

      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)

      for (let i = 0; i < 5; i++) await route.contractExploitListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(1)
      expect(res.status).to.have.been.calledWith(503)

      clock.tick(retryDelayMs + 1)
      await route.contractExploitListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(2)
      expect(res.status.lastCall).to.have.been.calledWith(200)
    })

    it('retries after the listener fails before a provider connection exists', async () => {
      req.body.walletAddress = addressFor(0)
      route.ethersLoader.load.onFirstCall().rejects(new Error('module load failed'))

      await route.contractExploitListener()(req, res)
      expect(res.status.lastCall).to.have.been.calledWith(500)

      clock.tick(retryDelayMs + 1)
      await route.contractExploitListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(1)
      expect(res.status.lastCall).to.have.been.calledWith(200)
    })

    it('handles a failed event subscription by closing the provider and backing off', async () => {
      req.body.walletAddress = addressFor(0)
      FakeContract.failWith = new Error('provider destroyed; cancelled request')

      await route.contractExploitListener()(req, res)

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
      await route.contractExploitListener()(req, res)
      expect(res.status.lastCall).to.have.been.calledWith(503)
    })

    it('does not report success before the provider connection is established', async () => {
      req.body.walletAddress = addressFor(0)
      route.ethersLoader.load.resolves({ ...fakeEthers, WebSocketProvider: class extends FakeProvider { getNetwork = sinon.stub().returns(new Promise(() => {})) } })

      const pending = route.contractExploitListener()(req, res)
      await new Promise(resolve => setImmediate(resolve))
      expect(res.status).to.have.callCount(0)
      FakeProvider.instances[0].websocket.onerror(new Error('connection refused'))
      await pending

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
    })

    it('recovers when the socket closes before the provider connection is established', async () => {
      req.body.walletAddress = addressFor(0)
      route.ethersLoader.load.resolves({ ...fakeEthers, WebSocketProvider: class extends FakeProvider { getNetwork = sinon.stub().returns(new Promise(() => {})) } })

      const pending = route.contractExploitListener()(req, res)
      await new Promise(resolve => setImmediate(resolve))
      FakeProvider.instances[0].websocket.onclose()
      await pending

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)

      route.ethersLoader.load.resolves(fakeEthers)
      clock.tick(retryDelayMs + 1)
      await route.contractExploitListener()(req, res)
      expect(FakeProvider.instances).to.have.lengthOf(2)
      expect(res.status.lastCall).to.have.been.calledWith(200)
    })

    it('gives up on a provider connection that never answers', async () => {
      req.body.walletAddress = addressFor(0)
      clock.restore()
      clock = sinon.useFakeTimers({ now: Date.now(), toFake: ['Date', 'setTimeout', 'clearTimeout'] })
      route.ethersLoader.load.resolves({ ...fakeEthers, WebSocketProvider: class extends FakeProvider { getNetwork = sinon.stub().returns(new Promise(() => {})) } })

      const pending = route.contractExploitListener()(req, res)
      await new Promise(resolve => setImmediate(resolve))
      clock.tick(10001)
      await pending

      expect(res.status).to.have.been.calledOnceWith(500)
      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
    })

    it('closes the socket of a failed provider instead of destroying it with requests still queued', async () => {
      req.body.walletAddress = addressFor(0)
      await route.contractExploitListener()(req, res)
      FakeProvider.instances[0].websocket.onerror(new Error('connection refused'))

      expect(FakeProvider.instances[0].websocket.close.callCount).to.equal(1)
      expect(FakeProvider.instances[0].destroy.callCount).to.equal(0)
    })

    it('does not leave an unhandled rejection when a real provider fails to connect', async () => {
      req.body.walletAddress = addressFor(0)
      const unhandled: unknown[] = []
      const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
      const mochaListeners = process.listeners('unhandledRejection')
      process.removeAllListeners('unhandledRejection')
      process.on('unhandledRejection', onUnhandled)
      try {
        route.ethersLoader.load.resolves({ ...ethers, WebSocketProvider: class extends ethers.WebSocketProvider { constructor () { super('ws://127.0.0.1:1') } } })
        await route.contractExploitListener()(req, res)
        await new Promise(resolve => setTimeout(resolve, 200))
      } finally {
        process.removeListener('unhandledRejection', onUnhandled)
        mochaListeners.forEach(listener => process.on('unhandledRejection', listener))
      }

      expect(unhandled).to.have.lengthOf(0)
      expect(res.status).to.have.been.calledOnceWith(500)
    })

    it('does not return internal error details when the listener cannot be created', async () => {
      req.body.walletAddress = addressFor(0)
      FakeProvider.failWith = new Error('connect failed for wss://provider.example/v2/some-key')

      await route.contractExploitListener()(req, res)

      expect(res.status).to.have.been.calledWith(500)
      expect(res.json).to.have.been.calledOnceWithExactly(genericError)
    })

    it('keeps only a bounded number of connected wallets', async () => {
      for (let i = 0; i <= 1000; i++) {
        req.body.walletAddress = addressFor(i)
        await route.contractExploitListener()(req, res)
      }

      challenges.web3WalletChallenge = { solved: false, save: () => ({ then () {} }) } as unknown as Challenge
      FakeContract.handlers.ContractExploited(ethers.getAddress(addressFor(0)))
      expect(challenges.web3WalletChallenge.solved).to.equal(false)

      FakeContract.handlers.ContractExploited(ethers.getAddress(addressFor(1000)))
      expect(challenges.web3WalletChallenge.solved).to.equal(true)
    })
  })
})
