/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { SecurityAnswerModel } from '../models/securityAnswer'
import { UserModel } from '../models/user'
import { SecurityQuestionModel } from '../models/securityQuestion'
import * as security from '../lib/insecurity'

export function securityQuestion () {
  return async ({ query }: Request, res: Response, next: NextFunction) => {
    const email = query.email
    try {
      const answer = await SecurityAnswerModel.findOne({
        include: [{
          model: UserModel,
          where: { email: email?.toString() }
        }]
      })
      if (answer != null) {
        const question = await SecurityQuestionModel.findByPk(answer.SecurityQuestionId)
        res.json({ question })
      } else {
        // Unknown addresses get a stable decoy question so responses do not reveal which emails have accounts
        const questions = await SecurityQuestionModel.findAll({ order: [['id', 'ASC']] })
        const index = parseInt(security.hmac(String(email)).slice(0, 8), 16) % questions.length
        res.json({ question: questions[index] })
      }
    } catch (error) {
      next(error)
    }
  }
}
