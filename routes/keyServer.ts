/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response } from 'express'

export function serveJwtPublicKey () {
  return (req: Request, res: Response) => {
    res.sendFile(path.resolve('encryptionkeys/jwt.pub'))
  }
}
