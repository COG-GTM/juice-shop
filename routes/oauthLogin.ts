/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
import crypto from 'node:crypto'
import config from 'config'
import { type Request, type Response, type NextFunction } from 'express'

import { BasketModel } from '../models/basket'
import { UserModel } from '../models/user'
import { WalletModel } from '../models/wallet'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function oauthLogin () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const accessToken = req.body?.accessToken
    if (typeof accessToken !== 'string' || accessToken === '') {
      res.status(401).send(res.__('Invalid email or password.'))
      return
    }
    try {
      const tokenInfoResponse = await fetch(`https://oauth2.googleapis.com/tokeninfo?access_token=${encodeURIComponent(accessToken)}`)
      const tokenInfo = tokenInfoResponse.ok ? await tokenInfoResponse.json() : null
      if (tokenInfo?.aud !== config.get<string>('application.googleOauth.clientId') || String(tokenInfo.email_verified) !== 'true' || typeof tokenInfo.email !== 'string' || tokenInfo.email === '') {
        res.status(401).send(res.__('Invalid email or password.'))
        return
      }
      const [user, created] = await UserModel.findOrCreate({
        where: { email: tokenInfo.email },
        defaults: { email: tokenInfo.email, password: crypto.randomBytes(32).toString('base64url') }
      })
      if (created) await WalletModel.create({ UserId: user.id })
      if (user.totpSecret) {
        res.status(401).json({
          status: 'totp_token_required',
          data: { tmpToken: security.authorize({ userId: user.id, type: 'password_valid_needs_second_factor_token' }) }
        })
        return
      }
      const [basket] = await BasketModel.findOrCreate({ where: { UserId: user.id } })
      const authenticatedUser = { ...utils.queryResultToJson(user), bid: basket.id }
      const token = security.authorize(authenticatedUser)
      security.authenticatedUsers.put(token, authenticatedUser)
      res.json({ authentication: { token, bid: basket.id, umail: user.email } })
    } catch (error) {
      next(error)
    }
  }
}
