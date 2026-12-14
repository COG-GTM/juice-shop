/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import { type Request, type Response } from 'express'

const clientConfigKeys = ['application', 'challenges', 'hackingInstructor', 'ctf']

export function retrieveAppConfiguration () {
  return (_req: Request, res: Response) => {
    const fullConfig = structuredClone(config.util.toObject(config))
    const safeConfig: Record<string, any> = {}
    for (const key of clientConfigKeys) {
      if (fullConfig[key] !== undefined) {
        safeConfig[key] = fullConfig[key]
      }
    }
    if (safeConfig.application?.chatBot) {
      delete safeConfig.application.chatBot.llmApiUrl
    }
    res.json({ config: safeConfig })
  }
}
