/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { SecurityAnswerModel } from '../models/securityAnswer'
import { UserModel } from '../models/user'
import { SecurityQuestionModel } from '../models/securityQuestion'

const decoySecret = process.env.SECURITY_QUESTION_DECOY_SECRET || crypto.randomBytes(32).toString('hex')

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
      const questions = await SecurityQuestionModel.findAll({ order: [['id', 'ASC']] })
      let question = questions.find(q => q.id === answer?.SecurityQuestionId)
      if (question == null && questions.length > 0) {
        // Unregistered emails get a stable decoy question so the response does not reveal whether an account exists
        const index = parseInt(crypto.createHmac('sha256', decoySecret).update(String(email)).digest('hex').substring(0, 8), 16) % questions.length
        question = questions[index]
      }
      res.json({ question })
    } catch (error) {
      next(error)
    }
  }
}
