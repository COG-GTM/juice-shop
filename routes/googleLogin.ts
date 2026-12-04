/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
import { type Request, type Response, type NextFunction } from 'express'
import config from 'config'

import { BasketModel } from '../models/basket'
import { UserModel } from '../models/user'
import { OAuthAccountModel } from '../models/oauthAccount'
import { WalletModel } from '../models/wallet'
import * as models from '../models/index'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'
import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'

const tokenInfoUrl = 'https://oauth2.googleapis.com/tokeninfo'

interface GoogleTokenInfo {
  aud?: string
  azp?: string
  email?: string
  email_verified?: string | boolean
  expires_in?: string | number
  sub?: string
}

interface GoogleIdentity {
  email: string
  subject: string
}

export async function verifyGoogleAccessToken (accessToken: string): Promise<GoogleIdentity | null> {
  const clientId = config.get<string>('application.googleOauth.clientId')
  if (!clientId) return null

  const response = await fetch(tokenInfoUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ access_token: accessToken }),
    signal: AbortSignal.timeout(5000)
  })
  if (!response.ok) return null

  const tokenInfo = await response.json() as GoogleTokenInfo
  if (tokenInfo.aud !== clientId) return null
  if (tokenInfo.email_verified !== true && tokenInfo.email_verified !== 'true') return null
  if (!(Number(tokenInfo.expires_in) > 0)) return null
  if (typeof tokenInfo.email !== 'string' || tokenInfo.email.length === 0) return null
  if (typeof tokenInfo.sub !== 'string' || tokenInfo.sub.length === 0) return null

  return { email: tokenInfo.email, subject: tokenInfo.sub }
}

export function googleLogin () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const accessToken = req.body?.accessToken
    if (typeof accessToken !== 'string' || accessToken.length === 0) {
      return res.status(401).send(res.__('Invalid email or password.'))
    }

    try {
      const identity = await verifyGoogleAccessToken(accessToken).catch(() => null)
      if (identity == null) {
        return res.status(401).send(res.__('Invalid email or password.'))
      }
      const { email, subject } = identity

      let user = await UserModel.findOne({ where: { email } })
      if (user == null) {
        user = await models.sequelize.transaction(async (transaction) => {
          const newUser = await UserModel.create({ email }, { transaction })
          await OAuthAccountModel.create({ UserId: newUser.id, provider: 'google', subject }, { transaction })
          await WalletModel.create({ UserId: newUser.id }, { transaction })
          return newUser
        })
      } else {
        const account = await OAuthAccountModel.findOne({ where: { UserId: user.id, provider: 'google' } })
        if (account == null || (account.subject != null && account.subject !== subject)) {
          return res.status(401).send(res.__('Invalid email or password.'))
        }
        if (account.subject == null) await account.update({ subject })
      }

      challengeUtils.solveIf(challenges.oauthUserPasswordChallenge, () => { return email === 'bjoern.kimminich@gmail.com' })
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
    } catch (error) {
      next(error)
    }
  }
}
