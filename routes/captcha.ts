/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomInt } from 'node:crypto'
import { type Request, type Response, type NextFunction } from 'express'
import { Op } from 'sequelize'
import { CaptchaModel } from '../models/captcha'

const CAPTCHA_TTL_MS = 5 * 60 * 1000

export function captchas () {
  return async (req: Request, res: Response) => {
    await CaptchaModel.destroy({ where: { createdAt: { [Op.lt]: new Date(Date.now() - CAPTCHA_TTL_MS) } } })

    const captchaId = randomInt(1, 2 ** 48)
    const operators = ['*', '+', '-']

    const firstTerm = Math.floor((Math.random() * 10) + 1)
    const secondTerm = Math.floor((Math.random() * 10) + 1)
    const thirdTerm = Math.floor((Math.random() * 10) + 1)

    const firstOperator = operators[Math.floor((Math.random() * 3))]
    const secondOperator = operators[Math.floor((Math.random() * 3))]

    const expression = firstTerm.toString() + firstOperator + secondTerm.toString() + secondOperator + thirdTerm.toString()
    const answer = eval(expression).toString() // eslint-disable-line no-eval

    const captchaInstance = CaptchaModel.build({
      captchaId,
      captcha: expression,
      answer
    })
    await captchaInstance.save()
    res.set('Cache-Control', 'no-store')
    res.json({ captchaId, captcha: expression })
  }
}

export const verifyCaptcha = () => async (req: Request, res: Response, next: NextFunction) => {
  try {
    const captcha = await CaptchaModel.findOne({ where: { captchaId: req.body.captchaId } })
    const consumed = (captcha != null) && await CaptchaModel.destroy({ where: { id: captcha.id } }) > 0
    const expired = (captcha == null) || captcha.createdAt.getTime() < Date.now() - CAPTCHA_TTL_MS
    if (consumed && !expired && req.body.captcha === captcha.answer) {
      next()
    } else {
      res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
    }
  } catch (error) {
    next(error)
  }
}
