/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
import express, { type NextFunction, type Request, type Response } from 'express'
import config from 'config'
import { rateLimit } from 'express-rate-limit'
import { themes } from '../views/themes/themes'
import * as utils from '../lib/utils'
import { AllHtmlEntities as Entities } from 'html-entities'

import { SecurityQuestionModel } from '../models/securityQuestion'
import { PrivacyRequestModel } from '../models/privacyRequests'
import { SecurityAnswerModel } from '../models/securityAnswer'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'

const entities = new Entities()

const router = express.Router()

router.get('/', (req: Request, res: Response, next: NextFunction) => {
  void (async () => {
    try {
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (!loggedInUser?.data) {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
      const email = loggedInUser.data.email

      const answer = await SecurityAnswerModel.findOne({
        include: [{
          model: UserModel,
          where: { email }
        }]
      })
      if (answer == null) {
        throw new Error('No answer found!')
      }
      const question = await SecurityQuestionModel.findByPk(answer.SecurityQuestionId)
      if (question == null) {
        throw new Error('No question found!')
      }

      const themeKey = config.get<string>('application.theme') as keyof typeof themes
      const theme = themes[themeKey] || themes['bluegrey-lightgreen']
      res.render('dataErasureForm', {
        userEmail: email,
        securityQuestion: question.question,
        _title_: entities.encode(config.get<string>('application.name')),
        _favicon_: utils.extractFilename(config.get('application.favicon')),
        _bgColor_: theme.bgColor,
        _textColor_: theme.textColor,
        _navColor_: theme.navColor,
        _primLight_: theme.primLight,
        _primDark_: theme.primDark,
        _logo_: utils.extractFilename(config.get('application.logo'))
      })
    } catch (error) {
      next(error)
    }
  })()
})

interface DataErasureRequestParams {
  email?: unknown
  securityAnswer?: unknown
}

const answerGuessLimit = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 10,
  skipSuccessfulRequests: true,
  validate: false,
  skip: (req: Request) => utils.isCrossSiteRequest(req),
  keyGenerator: (req: Request) => {
    const userId = security.authenticatedUsers.get(req.cookies?.token)?.data?.id
    return userId != null ? `user:${userId}` : `ip:${req.ip}`
  }
})

router.post('/', answerGuessLimit, (req: Request<Record<string, unknown>, Record<string, unknown>, DataErasureRequestParams>, res: Response, next: NextFunction): void => {
  void (async () => {
    try {
      if (utils.isCrossSiteRequest(req)) {
        res.status(403)
        next(new Error('Cross-site data erasure request blocked'))
        return
      }
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (!loggedInUser?.data) {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }

      const { email, securityAnswer } = req.body
      const answer = await SecurityAnswerModel.findOne({ where: { UserId: loggedInUser.data.id } })
      if (typeof email !== 'string' || typeof securityAnswer !== 'string' || answer == null ||
        email.toLowerCase() !== String(loggedInUser.data.email).toLowerCase() || security.hmac(securityAnswer) !== answer.answer) {
        res.status(401)
        next(new Error('Email address or security answer is not correct'))
        return
      }

      await PrivacyRequestModel.create({
        UserId: loggedInUser.data.id,
        deletionRequested: true
      })

      res.clearCookie('token')

      const themeKey = config.get<string>('application.theme') as keyof typeof themes
      const theme = themes[themeKey] || themes['bluegrey-lightgreen']
      res.render('dataErasureResult', {
        _title_: entities.encode(config.get<string>('application.name')),
        _favicon_: utils.extractFilename(config.get('application.favicon')),
        _bgColor_: theme.bgColor,
        _textColor_: theme.textColor,
        _navColor_: theme.navColor,
        _primLight_: theme.primLight,
        _primDark_: theme.primDark,
        _logo_: utils.extractFilename(config.get('application.logo'))
      })
    } catch (error) {
      next(error)
    }
  })()
})

export default router
