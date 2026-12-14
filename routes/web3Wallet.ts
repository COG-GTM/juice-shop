import { type Request, type Response } from 'express'

import logger from '../lib/logger'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { web3WalletABI } from '../data/static/contractABIs'

const web3WalletAddress = '0x413744D59d31AFDC2889aeE602636177805Bd7b0'
const MAX_TRACKED_WALLETS = 1000
const LISTENER_RETRY_DELAY_MS = 30000
const LISTENER_CONNECT_TIMEOUT_MS = 10000
const walletsConnected = new Set<string>()
let listener: Promise<void> | undefined
let activeProvider: unknown
let retryAfter = 0

export const ethersLoader = { load: async () => await import('ethers') }

async function createExploitListener () {
  let provider: any
  const resetListener = () => {
    if (activeProvider !== provider) return
    activeProvider = undefined
    listener = undefined
    retryAfter = Date.now() + LISTENER_RETRY_DELAY_MS
    try { provider?.websocket.close() } catch {}
  }
  try {
    const { WebSocketProvider, Contract } = await ethersLoader.load()
    provider = new WebSocketProvider(`wss://eth-sepolia.g.alchemy.com/v2/${process.env.ALCHEMY_API_KEY ?? ''}`)
    activeProvider = provider
    await new Promise<void>((resolve, reject) => {
      const onFailure = (error: any) => {
        clearTimeout(connectTimeout)
        logger.error(`WebSocket error (Contract Exploit Listener): ${error?.message ?? String(error)}`)
        resetListener()
        reject(error)
      }
      const connectTimeout = setTimeout(() => { onFailure(new Error('connection timed out')) }, LISTENER_CONNECT_TIMEOUT_MS)
      provider.websocket.onerror = onFailure
      provider.websocket.onclose = () => { onFailure(new Error('connection closed')) }
      provider.getNetwork().then(() => { clearTimeout(connectTimeout); resolve() }, reject)
    })
    const contract = new Contract(web3WalletAddress, web3WalletABI, provider)
    await contract.on('ContractExploited', (exploiter: string) => {
      if (walletsConnected.has(exploiter)) {
        walletsConnected.delete(exploiter)
        challengeUtils.solveIf(challenges.web3WalletChallenge, () => true)
      }
    })
  } catch (error) {
    resetListener()
    throw error
  }
}

export function contractExploitListener () {
  return async (req: Request, res: Response) => {
    try {
      const { isAddress, getAddress } = await ethersLoader.load()
      const metamaskAddress = req.body?.walletAddress
      if (!isAddress(metamaskAddress)) {
        res.status(400).json({ success: false, message: 'Invalid wallet address' })
        return
      }
      if (listener === undefined && Date.now() >= retryAfter) {
        listener = createExploitListener()
      }
      if (listener === undefined) {
        res.status(503).json({ success: false, message: 'Event Listener unavailable, please try again later' })
        return
      }
      await listener
      const normalizedAddress = getAddress(metamaskAddress)
      walletsConnected.delete(normalizedAddress)
      if (walletsConnected.size >= MAX_TRACKED_WALLETS) {
        walletsConnected.delete(walletsConnected.values().next().value as string)
      }
      walletsConnected.add(normalizedAddress)
      res.status(200).json({ success: true, message: 'Event Listener Created' })
    } catch (error) {
      logger.error(`Error creating contract exploit listener: ${String(error)}`)
      res.status(500).json({ success: false, message: 'Internal server error' })
    }
  }
}
