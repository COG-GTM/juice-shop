/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import config from 'config'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges, users } from '../data/datacache'
import { BasketModel } from '../models/basket'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as models from '../models/index'
import { type User } from '../data/types'
import * as utils from '../lib/utils'

const SECOND_FACTOR_TOKEN_TTL_MS = 5 * 60 * 1000
export const MAX_SECOND_FACTOR_ATTEMPTS = 5
export const pendingSecondFactorLogins = new Map<string, { userId: number, expiresAt: number, failedAttempts: number }>()
let lastPendingSweepAt = 0

function issueSecondFactorToken (userId: number) {
  const now = Date.now()
  if (now - lastPendingSweepAt > SECOND_FACTOR_TOKEN_TTL_MS) {
    lastPendingSweepAt = now
    for (const [token, pending] of pendingSecondFactorLogins) {
      if (pending.expiresAt <= now) pendingSecondFactorLogins.delete(token)
    }
  }
  const tmpToken = crypto.randomBytes(32).toString('hex')
  pendingSecondFactorLogins.set(tmpToken, { userId, expiresAt: now + SECOND_FACTOR_TOKEN_TTL_MS, failedAttempts: 0 })
  return tmpToken
}

// vuln-code-snippet start loginAdminChallenge loginBenderChallenge loginJimChallenge
export function login () {
  function afterLogin (user: { data: User, bid: number }, res: Response, next: NextFunction) {
    verifyPostLoginChallenges(user) // vuln-code-snippet hide-line
    BasketModel.findOrCreate({ where: { UserId: user.data.id } })
      .then(([basket]: [BasketModel, boolean]) => {
        const token = security.authorize(user)
        user.bid = basket.id // keep track of original basket
        security.authenticatedUsers.put(token, user)
        res.json({ authentication: { token, bid: basket.id, umail: user.data.email } })
      }).catch((error: Error) => {
        next(error)
      })
  }

  return (req: Request, res: Response, next: NextFunction) => {
    const oauthDerivedPassword = Buffer.from(String(req.body.email ?? '').split('').reverse().join('')).toString('base64')
    if (String(req.body.password ?? '') === oauthDerivedPassword) {
      res.status(401).send(res.__('Invalid email or password.'))
      return
    }
    models.sequelize.query('SELECT * FROM Users WHERE email = $email AND password = $password AND deletedAt IS NULL', { bind: { email: String(req.body.email ?? ''), password: security.hash(String(req.body.password ?? '')) }, model: UserModel, plain: true }) // vuln-code-snippet vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge
      .then((authenticatedUser) => { // vuln-code-snippet neutral-line loginAdminChallenge loginBenderChallenge loginJimChallenge
        const user = utils.queryResultToJson(authenticatedUser)
        if (user.data?.id && user.data.totpSecret !== '') {
          res.status(401).json({
            status: 'totp_token_required',
            data: {
              tmpToken: issueSecondFactorToken(user.data.id)
            }
          })
        } else if (user.data?.id) {
          // @ts-expect-error FIXME some properties missing in user - vuln-code-snippet hide-line
          afterLogin(user, res, next)
        } else {
          res.status(401).send(res.__('Invalid email or password.'))
        }
      }).catch((error: Error) => {
        next(error)
      })
  }
  // vuln-code-snippet end loginAdminChallenge loginBenderChallenge loginJimChallenge

  function verifyPostLoginChallenges (user: { data: User }) {
    challengeUtils.solveIf(challenges.loginAdminChallenge, () => { return user.data.id === users.admin.id })
    challengeUtils.solveIf(challenges.loginJimChallenge, () => { return user.data.id === users.jim.id })
    challengeUtils.solveIf(challenges.loginBenderChallenge, () => { return user.data.id === users.bender.id })
    challengeUtils.solveIf(challenges.ghostLoginChallenge, () => { return user.data.id === users.chris.id })
    challengeUtils.solveIf(challenges.weakPasswordChallenge, () => { return user.data.email === 'admin@' + config.get<string>('application.domain') })
    challengeUtils.solveIf(challenges.loginRapperChallenge, () => { return user.data.email === 'mc.safesearch@' + config.get<string>('application.domain') })
    challengeUtils.solveIf(challenges.loginAmyChallenge, () => { return user.data.email === 'amy@' + config.get<string>('application.domain') })
    challengeUtils.solveIf(challenges.oauthUserPasswordChallenge, () => { return user.data.email === 'bjoern.kimminich@gmail.com' })
    if (challengeUtils.notSolved(challenges.ephemeralAccountantChallenge) && user.data.email === 'acc0unt4nt@' + config.get<string>('application.domain') && user.data.role === 'accounting') {
      UserModel.count({ where: { email: 'acc0unt4nt@' + config.get<string>('application.domain') } }).then((count: number) => {
        if (count === 0) {
          challengeUtils.solve(challenges.ephemeralAccountantChallenge)
        }
      }).catch(() => {
        throw new Error('Unable to verify challenges! Try again')
      })
    }
  }
}
