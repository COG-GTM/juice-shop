/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { Op } from 'sequelize'

import { ImageCaptchaModel } from '../models/imageCaptcha'
import * as security from '../lib/insecurity'

export function imageCaptchas () {
  return async (req: Request, res: Response) => {
    try {
      const { default: svgCaptcha } = await import('svg-captcha')
      const captcha = svgCaptcha.create({ size: 5, noise: 2, color: true })

      const user = security.authenticatedUsers.from(req)
      if (!user) {
        res.status(401).send(res.__('You need to be logged in to request a CAPTCHA.'))
        return
      }

      const imageCaptcha = {
        image: captcha.data,
        answer: captcha.text,
        UserId: user.data.id
      }
      const imageCaptchaInstance = ImageCaptchaModel.build(imageCaptcha)
      await imageCaptchaInstance.save()
      res.json({ image: imageCaptcha.image })
    } catch (error) {
      res.status(400).send(res.__('Unable to create CAPTCHA. Please try again.'))
    }
  }
}

const captchaWindowMs = 300000
const lastExportAt = new Map<number, number>()

export const verifyImageCaptcha = () => async (req: Request, res: Response, next: NextFunction) => {
  try {
    const UserId = security.authenticatedUsers.from(req)?.data?.id
    if (!UserId) {
      res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
      return
    }
    const now = Date.now()
    const captchas = await ImageCaptchaModel.findAll({
      limit: 1,
      where: {
        UserId,
        createdAt: {
          [Op.gt]: new Date(now - captchaWindowMs)
        }
      },
      order: [['createdAt', 'DESC']]
    })
    const captcha = captchas[0]
    const recentlyExported = now - (lastExportAt.get(UserId) ?? 0) < captchaWindowMs
    if (captcha != null || recentlyExported) {
      const consumed = captcha != null ? await ImageCaptchaModel.destroy({ where: { id: captcha.id } }) : 0
      if (captcha == null || consumed === 0 || req.body.answer !== captcha.answer) {
        res.status(401).send(res.__('Wrong answer to CAPTCHA. Please try again.'))
        return
      }
    }
    lastExportAt.set(UserId, now)
    next()
  } catch (error) {
    res.status(401).send(res.__('Something went wrong while submitting CAPTCHA. Please try again.'))
  }
}
