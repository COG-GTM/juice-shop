/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { resolveAllowlistedFile } from './fileServer'

const quarantineFiles = ['juicy_malware_linux_amd_64.url', 'juicy_malware_linux_arm_64.url', 'juicy_malware_macos_64.url', 'juicy_malware_windows_64.exe.url']

export function serveQuarantineFiles () {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    const resolved = resolveAllowlistedFile('ftp/quarantine', params.file, quarantineFiles)
    if (resolved) {
      res.sendFile(resolved)
    } else {
      res.status(403)
      next(new Error('File is not available for download!'))
    }
  }
}
