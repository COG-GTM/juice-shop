/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import config from 'config'
import { type Request, type Response } from 'express'
import { BasketModel } from '../models/basket'
import { UserModel } from '../models/user'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

const googleTokenInfoUrl = 'https://oauth2.googleapis.com/tokeninfo'

interface GoogleTokenInfo {
  aud?: string
  azp?: string
  email?: string
  email_verified?: string | boolean
  expires_in?: string | number
}

async function verifyGoogleAccessToken (accessToken: string): Promise<string | null> {
  const response = await fetch(googleTokenInfoUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ access_token: accessToken }).toString()
  })
  if (!response.ok) return null

  const tokenInfo = await response.json() as GoogleTokenInfo
  const clientId = config.get<string>('application.googleOauth.clientId')
  const issuedForThisApp = tokenInfo.aud === clientId || tokenInfo.azp === clientId
  const emailVerified = tokenInfo.email_verified === true || tokenInfo.email_verified === 'true'
  if (!issuedForThisApp || !emailVerified || !tokenInfo.email || Number(tokenInfo.expires_in) <= 0) return null

  return tokenInfo.email
}

export function oauthLogin () {
  return async (req: Request, res: Response) => {
    const accessToken = req.body?.accessToken
    if (typeof accessToken !== 'string' || accessToken.length === 0) {
      return res.status(400).send()
    }

    let email: string | null
    try {
      email = await verifyGoogleAccessToken(accessToken)
    } catch {
      email = null
    }
    if (!email) {
      return res.status(401).send()
    }

    let user = await UserModel.findOne({ where: { email } })
    if (user == null) {
      user = await UserModel.create({ email, password: crypto.randomBytes(32).toString('hex'), isOAuthUser: true })
    } else if (!user.isOAuthUser) {
      return res.status(401).send()
    }

    const plainUser = utils.queryResultToJson(user)
    if (user.totpSecret !== '') {
      return res.status(401).json({
        status: 'totp_token_required',
        data: {
          tmpToken: security.authorize({
            userId: user.id,
            type: 'password_valid_needs_second_factor_token'
          })
        }
      })
    }

    const [basket] = await BasketModel.findOrCreate({ where: { UserId: user.id } })
    const token = security.authorize(plainUser)
    // @ts-expect-error FIXME set new property for original basket
    plainUser.bid = basket.id
    security.authenticatedUsers.put(token, plainUser)
    res.json({ authentication: { token, bid: basket.id, umail: user.email } })
  }
}
