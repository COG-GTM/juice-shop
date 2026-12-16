/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { resolveAllowlistedFile } from './fileServer'

const publicKeyFiles = ['jwt.pub']

export function serveKeyFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const resolved = resolveAllowlistedFile('encryptionkeys', params.file, publicKeyFiles)
    if (resolved) {
      res.sendFile(resolved)
    } else {
      res.status(403)
      next(new Error('File is not available for download!'))
    }
  }
}
