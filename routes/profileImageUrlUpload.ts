/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs/promises'
import { type Request, type Response, type NextFunction } from 'express'
import { fileTypeFromBuffer } from 'file-type'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

const allowedImageTypes = ['jpg', 'png', 'gif', 'webp']
const maxImageBytes = 5 * 1024 * 1024
const maxUrlLength = 2000

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url: unknown = req.body.imageUrl
      let imageUrl: URL
      try {
        if (typeof url !== 'string' || url.length > maxUrlLength) throw new Error('Invalid image URL')
        imageUrl = new URL(url)
        if (imageUrl.protocol !== 'http:' && imageUrl.protocol !== 'https:') throw new Error('Invalid image URL')
      } catch {
        res.status(400)
        next(new Error('Image URL must be an http or https URL of at most ' + maxUrlLength + ' characters'))
        return
      }
      if (utils.isCrossSiteRequest(req)) {
        res.status(403)
        next(new Error('Cross-site profile image change blocked'))
        return
      }
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      let user: UserModel | null = null
      try {
        if (loggedInUser?.data) user = await UserModel.findByPk(loggedInUser.data.id)
      } catch (error) {
        next(error)
        return
      }
      if (!user) {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
      try {
        const { data } = await utils.fetchFromPublicUrl(imageUrl.href, maxImageBytes)
        const detectedType = await fileTypeFromBuffer(data)
        if (!detectedType || !allowedImageTypes.includes(detectedType.ext)) {
          throw new Error('URL did not return a supported image')
        }
        const fileName = `${user.id}.${detectedType.ext}`
        await fs.writeFile(`frontend/dist/frontend/assets/public/images/uploads/${fileName}`, data)
        await user.update({ profileImage: `/assets/public/images/uploads/${fileName}` })
      } catch (error) {
        try {
          await user.update({ profileImage: imageUrl.href })
          logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
        } catch (error) {
          next(error)
          return
        }
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
