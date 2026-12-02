/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { ChallengeModel } from '../models/challenge'
import { challenges } from '../data/datacache'
import { Op } from 'sequelize'
import * as continueCodes from '../lib/continueCode'

export function continueCode () {
  return (req: Request, res: Response) => {
    const ids: number[] = []
    for (const challenge of Object.values(challenges)) {
      if (challenge.solved) ids.push(challenge.id)
    }
    const continueCode = continueCodes.encode('challenges', ids)
    res.json({ continueCode })
  }
}

export function continueCodeFindIt () {
  return async (req: Request, res: Response) => {
    const ids: number[] = []
    const challenges = await ChallengeModel.findAll({ where: { codingChallengeStatus: { [Op.gte]: 1 } } })
    for (const challenge of challenges) {
      ids.push(challenge.id)
    }
    const continueCode = continueCodes.encode('findIt', ids)
    res.json({ continueCode })
  }
}

export function continueCodeFixIt () {
  return async (req: Request, res: Response) => {
    const ids: number[] = []
    const challenges = await ChallengeModel.findAll({ where: { codingChallengeStatus: { [Op.gte]: 2 } } })
    for (const challenge of challenges) {
      ids.push(challenge.id)
    }
    const continueCode = continueCodes.encode('fixIt', ids)
    res.json({ continueCode })
  }
}
