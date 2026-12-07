/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import config from 'config'
import { type Request, type Response } from 'express'
import { BasketModel } from '../models/basket'
import { OAuthAccountModel } from '../models/oauthAccount'
import { UserModel } from '../models/user'
import { WalletModel } from '../models/wallet'
import * as models from '../models/index'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

const googleTokenInfoUrl = 'https://oauth2.googleapis.com/tokeninfo'

interface GoogleTokenInfo {
  aud?: string
  azp?: string
  sub?: string
  email?: string
  email_verified?: string | boolean
  expires_in?: string | number
}

interface GoogleIdentity {
  subject: string
  email: string
}

async function verifyGoogleAccessToken (accessToken: string): Promise<GoogleIdentity | null> {
  const response = await fetch(googleTokenInfoUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ access_token: accessToken }).toString(),
    signal: AbortSignal.timeout(5000)
  })
  if (!response.ok) return null

  const tokenInfo = await response.json() as GoogleTokenInfo
  const clientId = config.get<string>('application.googleOauth.clientId')
  const issuedForThisApp = tokenInfo.aud === clientId || tokenInfo.azp === clientId
  const emailVerified = tokenInfo.email_verified === true || tokenInfo.email_verified === 'true'
  const expiresIn = Number(tokenInfo.expires_in ?? NaN)
  if (!issuedForThisApp || !emailVerified || !tokenInfo.sub || !tokenInfo.email || !Number.isFinite(expiresIn) || expiresIn <= 0) return null

  return { subject: tokenInfo.sub, email: tokenInfo.email }
}

async function findOrCreateOAuthUser ({ subject, email }: GoogleIdentity): Promise<UserModel | null> {
  const account = await OAuthAccountModel.findOne({ where: { subject } })
  if (account != null) return await UserModel.findByPk(account.UserId)

  if (await UserModel.findOne({ where: { email } }) != null) return null

  return await models.sequelize.transaction(async (transaction) => {
    const user = await UserModel.create({ email, password: crypto.randomBytes(32).toString('hex') }, { transaction })
    await OAuthAccountModel.create({ UserId: user.id, subject }, { transaction })
    await WalletModel.create({ UserId: user.id }, { transaction })
    return user
  })
}

export function oauthLogin () {
  return async (req: Request, res: Response) => {
    const accessToken = req.body?.accessToken
    if (typeof accessToken !== 'string' || accessToken.length === 0) {
      return res.status(400).send()
    }

    let identity: GoogleIdentity | null
    try {
      identity = await verifyGoogleAccessToken(accessToken)
    } catch {
      identity = null
    }
    if (identity == null) {
      return res.status(401).send()
    }

    const user = await findOrCreateOAuthUser(identity)
    if (user == null) {
      return res.status(401).send()
    }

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

    const plainUser = utils.queryResultToJson(user)
    const [basket] = await BasketModel.findOrCreate({ where: { UserId: user.id } })
    const token = security.authorize(plainUser)
    // @ts-expect-error FIXME set new property for original basket
    plainUser.bid = basket.id
    security.authenticatedUsers.put(token, plainUser)
    res.json({ authentication: { token, bid: basket.id, umail: user.email } })
  }
}
