/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
import { type Request, type Response } from 'express'
import crypto from 'node:crypto'
import config from 'config'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import { BasketModel } from '../models/basket'
import { UserModel } from '../models/user'
import { WalletModel } from '../models/wallet'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export const googleTokenInfoUrl = 'https://oauth2.googleapis.com/tokeninfo'

async function verifiedGoogleEmail (accessToken: string): Promise<string | null> {
  let tokenInfo
  try {
    const response = await fetch(`${googleTokenInfoUrl}?access_token=${encodeURIComponent(accessToken)}`)
    if (!response.ok) return null
    tokenInfo = await response.json()
  } catch {
    return null
  }
  const emailVerified = tokenInfo.email_verified === true || tokenInfo.email_verified === 'true'
  if (tokenInfo.aud !== config.get<string>('application.googleOauth.clientId') || !emailVerified || typeof tokenInfo.email !== 'string' || tokenInfo.email === '') {
    return null
  }
  return tokenInfo.email.toLowerCase()
}

export function oauthLogin () {
  return async (req: Request, res: Response) => {
    const accessToken = req.body?.accessToken
    if (typeof accessToken !== 'string' || accessToken === '') {
      res.status(400).json({ error: 'Missing OAuth access token' })
      return
    }

    const email = await verifiedGoogleEmail(accessToken)
    if (email === null) {
      res.status(401).json({ error: 'Invalid OAuth access token' })
      return
    }

    const [userModel] = await UserModel.findOrCreate({
      where: { email },
      defaults: { email, password: crypto.randomBytes(32).toString('hex') }
    })
    await WalletModel.findOrCreate({ where: { UserId: userModel.id } })
    const user = utils.queryResultToJson(userModel)

    challengeUtils.solveIf(challenges.oauthUserPasswordChallenge, () => { return email === 'bjoern.kimminich@gmail.com' })

    if (user.data.totpSecret !== '') {
      res.status(401).json({
        status: 'totp_token_required',
        data: {
          tmpToken: security.authorize({
            userId: user.data.id,
            type: 'password_valid_needs_second_factor_token'
          })
        }
      })
      return
    }

    const [basket] = await BasketModel.findOrCreate({ where: { UserId: user.data.id } })
    const token = security.authorize(user)
    security.authenticatedUsers.put(token, { ...user, bid: basket.id })
    res.json({ authentication: { token, bid: basket.id, umail: user.data.email } })
  }
}
