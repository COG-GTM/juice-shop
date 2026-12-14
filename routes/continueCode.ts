/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import Hashids from 'hashids/cjs'
import { type Request, type Response } from 'express'
import { ChallengeModel } from '../models/challenge'
import { challenges } from '../data/datacache'
import { Op } from 'sequelize'
import logger from '../lib/logger'

export type ContinueCodeScope = 'challenges' | 'findIt' | 'fixIt'

const configuredContinueCodeSecret = process.env.CONTINUE_CODE_SECRET
const continueCodeSecret = configuredContinueCodeSecret !== undefined && configuredContinueCodeSecret !== ''
  ? configuredContinueCodeSecret
  : (() => {
      logger.warn('CONTINUE_CODE_SECRET is not set: continue codes issued now cannot be restored after a restart')
      return crypto.randomBytes(32).toString('hex')
    })()

const signatureLength = 64

export function signContinueCode (scope: ContinueCodeScope, payload: string) {
  const signature = crypto.createHmac('sha256', continueCodeSecret).update(`${scope}:${payload}`).digest('hex')
  return payload + signature
}

export function verifiedContinueCodePayload (scope: ContinueCodeScope, continueCode: string): string | undefined {
  if (continueCode.length <= signatureLength) return undefined
  const payload = continueCode.slice(0, -signatureLength)
  const expected = Buffer.from(signContinueCode(scope, payload))
  const actual = Buffer.from(continueCode)
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected) ? payload : undefined
}

export function continueCode () {
  const hashids = new Hashids('this is my salt', 60, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890')
  return (req: Request, res: Response) => {
    const ids = []
    for (const challenge of Object.values(challenges)) {
      if (challenge.solved) ids.push(challenge.id)
    }
    const continueCode = ids.length > 0 ? signContinueCode('challenges', hashids.encode(ids)) : undefined
    res.json({ continueCode })
  }
}

export function continueCodeFindIt () {
  const hashids = new Hashids('this is the salt for findIt challenges', 60, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890')
  return async (req: Request, res: Response) => {
    const ids = []
    const challenges = await ChallengeModel.findAll({ where: { codingChallengeStatus: { [Op.gte]: 1 } } })
    for (const challenge of challenges) {
      ids.push(challenge.id)
    }
    const continueCode = ids.length > 0 ? signContinueCode('findIt', hashids.encode(ids)) : undefined
    res.json({ continueCode })
  }
}

export function continueCodeFixIt () {
  const hashids = new Hashids('yet another salt for the fixIt challenges', 60, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890')
  return async (req: Request, res: Response) => {
    const ids = []
    const challenges = await ChallengeModel.findAll({ where: { codingChallengeStatus: { [Op.gte]: 2 } } })
    for (const challenge of challenges) {
      ids.push(challenge.id)
    }
    const continueCode = ids.length > 0 ? signContinueCode('fixIt', hashids.encode(ids)) : undefined
    res.json({ continueCode })
  }
}
