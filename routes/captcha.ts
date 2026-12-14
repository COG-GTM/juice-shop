/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { CaptchaModel } from '../models/captcha'

function calculate (left: number, operator: string, right: number) {
  if (operator === '*') return left * right
  if (operator === '+') return left + right
  return left - right
}

export function captchas () {
  return async (req: Request, res: Response) => {
    const captchaId = req.app.locals.captchaId++
    const operators = ['*', '+', '-']

    const firstTerm = Math.floor((Math.random() * 10) + 1)
    const secondTerm = Math.floor((Math.random() * 10) + 1)
    const thirdTerm = Math.floor((Math.random() * 10) + 1)

    const firstOperator = operators[Math.floor((Math.random() * 3))]
    const secondOperator = operators[Math.floor((Math.random() * 3))]

    const expression = firstTerm.toString() + firstOperator + secondTerm.toString() + secondOperator + thirdTerm.toString()
    const answer = (secondOperator === '*' && firstOperator !== '*'
      ? calculate(firstTerm, firstOperator, secondTerm * thirdTerm)
      : calculate(calculate(firstTerm, firstOperator, secondTerm), secondOperator, thirdTerm)).toString()

    await CaptchaModel.build({ captchaId, captcha: expression, answer }).save()
    res.json({ captchaId, captcha: expression })
  }
}

export const verifyCaptcha = () => async (req: Request, res: Response, next: NextFunction) => {
  try {
    const captcha = req.body.captchaId != null ? await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } }) : null
    const consumed = captcha != null ? await CaptchaModel.destroy({ where: { captchaId: captcha.captchaId } }) : 0
    if (captcha != null && consumed > 0 && String(req.body.captcha) === captcha.answer) {
      next()
    } else {
      res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
    }
  } catch (error) {
    next(error)
  }
}
