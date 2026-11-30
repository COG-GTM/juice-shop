/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import config from 'config'
import { type Request, type Response } from 'express'

type Allowlist = { [key: string]: true | Allowlist }

const publicConfigAllowlist: Allowlist = {
  application: {
    domain: true,
    name: true,
    logo: true,
    theme: true,
    showGitHubLinks: true,
    altcoinName: true,
    privacyContactEmail: true,
    social: true,
    chatBot: {
      name: true,
      avatar: true,
      sampleQuestions: true
    },
    recyclePage: true,
    welcomeBanner: true,
    googleOauth: {
      clientId: true,
      authorizedRedirects: true
    }
  },
  challenges: {
    codingChallengesEnabled: true,
    restrictToTutorialsFirst: true
  },
  hackingInstructor: {
    isEnabled: true,
    hintPlaybackSpeed: true
  },
  ctf: {
    showFlagsInNotifications: true,
    showCountryDetailsInNotifications: true,
    systemWideNotifications: {
      url: true,
      pollFrequencySeconds: true
    }
  }
}

function pick (source: any, allowlist: Allowlist): Record<string, unknown> {
  const result: Record<string, unknown> = {}
  if (source === null || typeof source !== 'object') return result
  for (const [key, rule] of Object.entries(allowlist)) {
    if (source[key] === undefined || !Object.prototype.hasOwnProperty.call(source, key)) continue
    result[key] = rule === true || source[key] === null ? structuredClone(source[key]) : pick(source[key], rule)
  }
  return result
}

export function retrieveAppConfiguration () {
  return (_req: Request, res: Response) => {
    res.json({ config: pick(config.util.toObject(config), publicConfigAllowlist) })
  }
}
