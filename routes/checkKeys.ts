import { type Request, type Response } from 'express'
import logger from '../lib/logger'
import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'

const walletAddress = '0x8343d2eb2B13A2495De435a1b15e85b98115Ce05'
const walletPublicKey = '0x02c7a2a93289c9fbda5990bac6596993e9bb0a8d3f178175a80b7cfd983983f506'

export function checkKeys () {
  return async (req: Request, res: Response) => {
    try {
      const { Wallet } = await import('ethers')
      const submittedKey = req.body.privateKey
      let isWalletPrivateKey = false
      try {
        isWalletPrivateKey = new Wallet(submittedKey).address === walletAddress
      } catch {}
      challengeUtils.solveIf(challenges.nftUnlockChallenge, () => isWalletPrivateKey)
      if (isWalletPrivateKey) {
        res.status(200).json({ success: true, message: 'Challenge successfully solved', status: challenges.nftUnlockChallenge })
      } else {
        if (submittedKey === walletAddress) {
          res.status(401).json({ success: false, message: 'Looks like you entered the public address of my ethereum wallet!', status: challenges.nftUnlockChallenge })
        } else if (submittedKey === walletPublicKey) {
          res.status(401).json({ success: false, message: 'Looks like you entered the public key of my ethereum wallet!', status: challenges.nftUnlockChallenge })
        } else {
          res.status(401).json({ success: false, message: 'Looks like you entered a non-Ethereum private key to access me.', status: challenges.nftUnlockChallenge })
        }
      }
    } catch (error) {
      logger.error(`Error checking submitted wallet key: ${String(error)}`)
      res.status(500).json({ success: false, message: 'Internal server error' })
    }
  }
}

export function nftUnlocked () {
  return (req: Request, res: Response) => {
    try {
      res.status(200).json({ status: challenges.nftUnlockChallenge.solved })
    } catch (error) {
      logger.error(`Error reading NFT unlock status: ${String(error)}`)
      res.status(500).json({ success: false, message: 'Internal server error' })
    }
  }
}
