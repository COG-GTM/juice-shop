/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import type { StaticUser } from '../../data/staticData'
import type { ChallengeKey } from '../../models/challenge'

process.env.NODE_CONFIG = JSON.stringify({ application: { randomizeSeededPasswords: true } })

let app: Express
let domain: string
let seededUsers: StaticUser[]
let challenges: Record<ChallengeKey, { solved: boolean }>

before(async () => {
  const { default: config } = await import('config')
  const { createTestApp } = await import('./helpers/setup')
  const { loadStaticUserData } = await import('../../data/staticData')
  challenges = (await import('../../data/datacache')).challenges
  domain = config.get<string>('application.domain')
  seededUsers = await loadStaticUserData()
  app = (await createTestApp()).app
}, { timeout: 60000 })

const emailOf = (user: StaticUser) => user.customDomain ? user.email : `${user.email}@${domain}`

void describe('seeded user passwords with randomizeSeededPasswords enabled', () => {
  const challengeByUser: Record<string, ChallengeKey> = {
    admin: 'weakPasswordChallenge',
    support: 'loginSupportChallenge',
    rapper: 'loginRapperChallenge',
    amy: 'loginAmyChallenge',
    jannik: 'dlpPasswordSprayingChallenge',
    bjoernGoogle: 'oauthUserPasswordChallenge',
    LetUsTest: 'exposedCredentialsChallenge'
  }
  for (const [key, challenge] of Object.entries(challengeByUser)) {
    void it(`POST login as seeded user "${key}" with the password from users.yml is rejected`, async () => {
      const user = seededUsers.find(u => u.key === key)
      assert.ok(user)
      const res = await request(app)
        .post('/rest/user/login')
        .set({ 'content-type': 'application/json' })
        .send({ email: emailOf(user), password: user.password })

      assert.equal(res.status, 401)
      assert.equal(challenges[challenge].solved, false)
    })
  }
})

void describe('routes/login.ts', () => {
  void it('contains no plaintext password of a seeded user', () => {
    const source = fs.readFileSync(path.resolve('routes/login.ts'), 'utf8')
    const leaked = seededUsers.filter(u => u.password && source.includes(`'${u.password}'`)).map(u => u.key)
    assert.deepEqual(leaked, [])
  })
})
