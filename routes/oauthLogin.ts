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

const googleTokenInfoUrl = 'https://oauth2.googleapis.com/tokeninfo'

interface GoogleTokenInfo {
  aud?: string
  email?: string
  email_verified?: string | boolean
  expires_in?: string | number
}

export function legacyOAuthPassword (email: string) {
  return Buffer.from(email.split('').reverse().join(''), 'latin1').toString('base64')
}

export function rejectLegacyOAuthPassword () {
  return (req: Request, res: Response, next: NextFunction) => {
    const email = String(req.body?.email || '')
    const password = req.body?.password
    if (email !== '' && typeof password === 'string' && password === legacyOAuthPassword(email)) {
      res.status(401).send(res.__('Invalid email or password.'))
      return
    }
    next()
  }
}

async function verifyGoogleAccessToken (accessToken: string, clientId: string) {
  const response = await fetch(googleTokenInfoUrl, {
    method: 'POST',
    body: new URLSearchParams({ access_token: accessToken }),
    signal: AbortSignal.timeout(5000)
  })
  if (!response.ok) return null
  const tokenInfo = await response.json() as GoogleTokenInfo
  const isValid = tokenInfo.aud === clientId &&
    Number(tokenInfo.expires_in) > 0 &&
    String(tokenInfo.email_verified) === 'true' &&
    typeof tokenInfo.email === 'string' && tokenInfo.email !== ''
  return isValid ? tokenInfo.email as string : null
}

export function oauthLogin () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const accessToken = req.body?.accessToken
    if (!config.has('application.googleOauth.clientId')) {
      res.status(404).send(res.__('Invalid email or password.'))
      return
    }
    if (typeof accessToken !== 'string' || accessToken === '') {
      res.status(401).send(res.__('Invalid email or password.'))
      return
    }

    let email: string | null
    try {
      email = await verifyGoogleAccessToken(accessToken, config.get<string>('application.googleOauth.clientId'))
    } catch {
      email = null
    }
    if (!email) {
      res.status(401).send(res.__('Invalid email or password.'))
      return
    }

    try {
      const [userInstance] = await UserModel.findOrCreate({
        where: { email },
        defaults: { email, password: crypto.randomBytes(32).toString('hex') }
      })
      const user = utils.queryResultToJson(userInstance.get({ plain: true }))
      await WalletModel.findOrCreate({ where: { UserId: user.data.id } })
      if (user.data.totpSecret) {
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
      // @ts-expect-error FIXME some properties missing in user
      security.authenticatedUsers.put(token, { ...user, bid: basket.id })
      res.json({ authentication: { token, bid: basket.id, umail: user.data.email } })
    } catch (error) {
      next(error)
    }
  }
}
