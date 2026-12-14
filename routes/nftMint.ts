import { type Request, type Response } from 'express'

import logger from '../lib/logger'
import * as challengeUtils from '../lib/challengeUtils'
import { nftABI } from '../data/static/contractABIs'
import { challenges } from '../data/datacache'

const nftAddress = '0x41427790c94E7a592B17ad694eD9c06A02bb9C39'
const MAX_TRACKED_ADDRESSES = 1000
const LISTENER_RETRY_DELAY_MS = 30000
const LISTENER_CONNECT_TIMEOUT_MS = 10000
const addressesMinted = new Set<string>()
let listener: Promise<void> | undefined
let activeProvider: unknown
let retryAfter = 0

export const ethersLoader = { load: async () => await import('ethers') }

async function createMintListener () {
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
        logger.error(`WebSocket error (NFT Mint Listener): ${error?.message ?? String(error)}`)
        resetListener()
        reject(error)
      }
      const connectTimeout = setTimeout(() => { onFailure(new Error('connection timed out')) }, LISTENER_CONNECT_TIMEOUT_MS)
      provider.websocket.onerror = onFailure
      provider.websocket.onclose = () => { onFailure(new Error('connection closed')) }
      provider.getNetwork().then(() => { clearTimeout(connectTimeout); resolve() }, reject)
    })
    const contract = new Contract(nftAddress, nftABI, provider)
    await contract.on('NFTMinted', (minter: string) => {
      addressesMinted.delete(minter)
      if (addressesMinted.size >= MAX_TRACKED_ADDRESSES) {
        addressesMinted.delete(addressesMinted.values().next().value as string)
      }
      addressesMinted.add(minter)
    })
  } catch (error) {
    resetListener()
    throw error
  }
}

export function nftMintListener () {
  return async (req: Request, res: Response) => {
    try {
      if (listener === undefined && Date.now() >= retryAfter) {
        listener = createMintListener()
      }
      if (listener === undefined) {
        res.status(503).json({ success: false, message: 'Event Listener unavailable, please try again later' })
        return
      }
      await listener
      res.status(200).json({ success: true, message: 'Event Listener Created' })
    } catch (error) {
      logger.error(`Error creating NFT mint listener: ${String(error)}`)
      res.status(500).json({ success: false, message: 'Internal server error' })
    }
  }
}

export function walletNFTVerify () {
  return async (req: Request, res: Response) => {
    try {
      const { isAddress, getAddress } = await ethersLoader.load()
      const metamaskAddress = req.body.walletAddress
      const normalizedAddress = isAddress(metamaskAddress) ? getAddress(metamaskAddress) : undefined
      if (normalizedAddress !== undefined && addressesMinted.has(normalizedAddress)) {
        addressesMinted.delete(normalizedAddress)
        challengeUtils.solveIf(challenges.nftMintChallenge, () => true)
        res.status(200).json({ success: true, message: 'Challenge successfully solved', status: challenges.nftMintChallenge })
      } else {
        res.status(200).json({ success: false, message: 'Wallet did not mint the NFT', status: challenges.nftMintChallenge })
      }
    } catch (error) {
      logger.error(`Error verifying NFT mint: ${String(error)}`)
      res.status(500).json({ success: false, message: 'Internal server error' })
    }
  }
}
