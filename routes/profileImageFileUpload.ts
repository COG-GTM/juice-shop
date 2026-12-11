/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs/promises'
import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'
import { fileTypeFromBuffer } from 'file-type'

import logger from '../lib/logger'
import * as utils from '../lib/utils'
import { UserModel } from '../models/user'
import * as security from '../lib/insecurity'

const uploadsFolder = path.resolve('frontend/dist/frontend/assets/public/images/uploads')
const allowedImageTypes = ['jpg', 'png', 'gif', 'webp']

export function profileImageFileUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const file = req.file
    const buffer = file?.buffer
    if (buffer === undefined) {
      res.status(500)
      next(new Error('Illegal file type'))
      return
    }
    const uploadedFileType = await fileTypeFromBuffer(buffer)
    if (uploadedFileType === undefined) {
      res.status(500)
      next(new Error('Illegal file type'))
      return
    }
    if (uploadedFileType === null || !utils.startsWith(uploadedFileType.mime, 'image')) {
      res.status(415)
      next(new Error(`Profile image upload does not accept this file type${uploadedFileType ? (': ' + uploadedFileType.mime) : '.'}`))
      return
    }
    if (utils.isCrossSiteRequest(req)) {
      res.status(403)
      next(new Error('Cross-site profile image change blocked'))
      return
    }
    if (!allowedImageTypes.includes(uploadedFileType.ext)) {
      res.status(415)
      next(new Error(`Profile image upload does not accept this file type: ${uploadedFileType.mime}`))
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

    const fileName = `${user.id}.${uploadedFileType.ext}`
    try {
      await fs.writeFile(path.join(uploadsFolder, fileName), buffer)
    } catch (err) {
      logger.warn('Error writing file: ' + (err instanceof Error ? err.message : String(err)))
    }

    try {
      await user.update({ profileImage: `assets/public/images/uploads/${fileName}` })
    } catch (error) {
      next(error)
      return
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
