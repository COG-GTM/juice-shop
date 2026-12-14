/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'

import { SecurityAnswerModel } from '../models/securityAnswer'
import * as challengeUtils from '../lib/challengeUtils'
import { challenges, users } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'

const MAX_FAILED_RESET_ATTEMPTS = 5
const RESET_LOCKOUT_WINDOW_MS = 15 * 60 * 1000
export const failedResetAttempts = new Map<string, { count: number, firstFailureAt: number }>()
let lastResetSweepAt = 0

export function resetPassword () {
  return async ({ body, connection }: Request, res: Response, next: NextFunction) => {
    const email = body.email
    const answer = body.answer
    const newPassword = body.new
    const repeatPassword = body.repeat
    if (!email || !answer) {
      next(new Error('Blocked illegal activity by ' + connection.remoteAddress))
      return
    }
    if (!newPassword || newPassword === 'undefined') {
      res.status(401).send(res.__('Password cannot be empty.'))
      return
    }
    if (newPassword !== repeatPassword) {
      res.status(401).send(res.__('New and repeated password do not match.'))
      return
    }
    const accountKey = crypto.createHash('sha256').update(String(email)).digest('hex')
    const now = Date.now()
    let failures = failedResetAttempts.get(accountKey)
    if (failures && now - failures.firstFailureAt > RESET_LOCKOUT_WINDOW_MS) {
      failedResetAttempts.delete(accountKey)
      failures = undefined
    }
    if (failures && failures.count >= MAX_FAILED_RESET_ATTEMPTS) {
      res.status(429).send('Too many failed attempts. Please try again later.')
      return
    }
    if (!failures) {
      if (now - lastResetSweepAt > RESET_LOCKOUT_WINDOW_MS) {
        lastResetSweepAt = now
        for (const [key, entry] of failedResetAttempts) {
          if (now - entry.firstFailureAt > RESET_LOCKOUT_WINDOW_MS) failedResetAttempts.delete(key)
        }
      }
      failures = { count: 0, firstFailureAt: now }
      failedResetAttempts.set(accountKey, failures)
    }
    failures.count++
    try {
      const data = await SecurityAnswerModel.findOne({
        include: [{
          model: UserModel,
          where: { email: String(email) }
        }]
      })
      const user = data != null && security.hmac(String(answer)) === data.answer ? await UserModel.findByPk(data.UserId) : null
      if (user && user.role !== security.roles.admin && user.role !== security.roles.accounting) {
        failedResetAttempts.delete(accountKey)
        await user.update({ password: newPassword })
        verifySecurityAnswerChallenges(user)
        res.json({ user: { id: user.id, email: user.email } })
      } else {
        res.status(401).send(res.__('Wrong answer to security question.'))
      }
    } catch (error) {
      next(error)
    }
  }
}

function verifySecurityAnswerChallenges (user: UserModel) {
  challengeUtils.solveIf(challenges.resetPasswordJimChallenge, () => { return user.id === users.jim.id })
  challengeUtils.solveIf(challenges.resetPasswordBenderChallenge, () => { return user.id === users.bender.id })
  challengeUtils.solveIf(challenges.resetPasswordMortyChallenge, () => { return user.id === users.morty.id })
  challengeUtils.solveIf(challenges.resetPasswordBjoernOwaspChallenge, () => { return user.id === users.bjoernOwasp.id })
  challengeUtils.solveIf(challenges.resetPasswordUvoginChallenge, () => { return user.id === users.uvogin.id })
  challengeUtils.solveIf(challenges.geoStalkingMetaChallenge, () => { return user.id === users.john.id })
  challengeUtils.solveIf(challenges.geoStalkingVisualChallenge, () => { return user.id === users.emma.id })
}
