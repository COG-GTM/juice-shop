/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { AllHtmlEntities as Entities } from 'html-entities'
import config from 'config'
import fs from 'node:fs/promises'

import { themes } from '../views/themes/themes'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'

const entities = new Entities()

function favicon () {
  return utils.extractFilename(config.get('application.favicon'))
}

let profileTemplate: ((locals: Record<string, unknown>) => string) | undefined

async function getProfileTemplate () {
  if (profileTemplate === undefined) {
    const themeKey = config.get<string>('application.theme') as keyof typeof themes
    const theme = themes[themeKey] || themes['bluegrey-lightgreen']
    let template = await fs.readFile('views/userProfile.pug', { encoding: 'utf-8' })
    template = template.replace(/_username_/g, '#{username}')
    template = template.replace(/'([^'\n]*)_emailHash_([^'\n]*)'/g, "'$1' + emailHash + '$2'")
    template = template.replace(/_title_/g, entities.encode(config.get<string>('application.name')))
    template = template.replace(/_favicon_/g, favicon())
    template = template.replace(/_bgColor_/g, theme.bgColor)
    template = template.replace(/_textColor_/g, theme.textColor)
    template = template.replace(/_navColor_/g, theme.navColor)
    template = template.replace(/_primLight_/g, theme.primLight)
    template = template.replace(/_primDark_/g, theme.primDark)
    template = template.replace(/_logo_/g, utils.extractFilename(config.get('application.logo')))
    const pug = (await import('pug')).default
    profileTemplate = pug.compile(template)
  }
  return profileTemplate
}

function imageSourceOf (profileImage?: string) {
  try {
    const { protocol, origin } = new URL(profileImage ?? '')
    return protocol === 'http:' || protocol === 'https:' ? ` ${origin}` : ''
  } catch {
    return ''
  }
}

export function getUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    let template: (locals: Record<string, unknown>) => string
    try {
      template = await getProfileTemplate()
    } catch (err) {
      next(err)
      return
    }

    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
    if (!loggedInUser?.data) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress)); return
    }

    let user: UserModel | null
    try {
      user = await UserModel.findByPk(loggedInUser.data.id)
    } catch (error) {
      next(error)
      return
    }

    if (!user) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    try {
      res.set({
        'Content-Security-Policy': `img-src 'self'${imageSourceOf(user.profileImage)}; script-src 'self' 'unsafe-eval'`
      })
      res.send(template({ ...user.get({ plain: true }), username: user.username, emailHash: security.hash(user.email) }))
    } catch (err) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
    }
  }
}
