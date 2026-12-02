import { type Request, type Response } from 'express'

import logger from '../lib/logger'
import * as utils from '../lib/utils'
import * as security from '../lib/insecurity'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { web3WalletABI } from '../data/static/contractABIs'

const web3WalletAddress = '0x413744D59d31AFDC2889aeE602636177805Bd7b0'
export const MAX_CONNECTED_WALLETS = 1000
export const walletsConnected = new Map<string, string>()
let isEventListenerCreated = false

export function addConnectedWallet (userKey: string, address: string) {
  walletsConnected.delete(userKey)
  if (walletsConnected.size >= MAX_CONNECTED_WALLETS) {
    const oldest = walletsConnected.keys().next().value
    if (oldest !== undefined) walletsConnected.delete(oldest)
  }
  walletsConnected.set(userKey, address)
}

export function removeConnectedWallet (address: string) {
  let removed = false
  for (const [userKey, connectedAddress] of walletsConnected) {
    if (connectedAddress === address) {
      walletsConnected.delete(userKey)
      removed = true
    }
  }
  return removed
}

export function contractExploitListener () {
  return async (req: Request, res: Response) => {
    const { isAddress, getAddress } = await import('ethers')
    const walletAddress = req.body?.walletAddress
    if (typeof walletAddress !== 'string' || !isAddress(walletAddress)) {
      res.status(400).json({ success: false, message: 'Invalid wallet address' })
      return
    }
    const userId = security.decode(utils.jwtFrom(req))?.data?.id
    if (userId === undefined || userId === null) {
      res.status(401).json({ success: false, message: 'Unauthorized' })
      return
    }
    addConnectedWallet(String(userId), getAddress(walletAddress))
    try {
      if (!isEventListenerCreated) {
        const { WebSocketProvider, Contract } = await import('ethers')
        const provider = new WebSocketProvider(`wss://eth-sepolia.g.alchemy.com/v2/${process.env.ALCHEMY_API_KEY ?? ''}`)
        provider.websocket.onerror = (error: any) => {
          logger.error(`WebSocket error (Contract Exploit Listener): ${error.message || error}`)
          isEventListenerCreated = false
        }
        const contract = new Contract(web3WalletAddress, web3WalletABI, provider as any)
        void contract.on('ContractExploited', (exploiter: string) => {
          if (removeConnectedWallet(exploiter)) {
            challengeUtils.solveIf(challenges.web3WalletChallenge, () => true)
          }
        })
        isEventListenerCreated = true
      }
      res.status(200).json({ success: true, message: 'Event Listener Created' })
    } catch (error) {
      res.status(500).json(utils.getErrorMessage(error))
    }
  }
}
