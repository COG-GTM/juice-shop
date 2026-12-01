/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import * as challengeUtils from '../../lib/challengeUtils'
import { challenges, notifications } from '../../data/datacache'
import { type Challenge } from 'data/types'

const expect = chai.expect

describe('challengeUtils', () => {
  beforeEach(() => {
    challenges.scoreBoardChallenge = { id: 42, name: 'scoreBoardChallenge' } as unknown as Challenge
  })

  describe('findChallengeByName', () => {
    it('returns undefined for non-existing challenge', () => {
      expect(challengeUtils.findChallengeByName('blubbChallenge')).to.equal(undefined)
    })

    it('returns existing challenge', () => {
      expect(challengeUtils.findChallengeByName('scoreBoardChallenge')).to.deep.equal({ id: 42, name: 'scoreBoardChallenge' })
    })
  })

  describe('findChallengeById', () => {
    it('returns undefined for non-existing challenge', () => {
      expect(challengeUtils.findChallengeById(43)).to.equal(undefined)
    })

    it('returns existing challenge', () => {
      expect(challengeUtils.findChallengeById(42)).to.deep.equal({ id: 42, name: 'scoreBoardChallenge' })
    })
  })

  describe('sendNotification', () => {
    afterEach(() => {
      notifications.splice(0, notifications.length)
    })

    it('keeps the original and only the latest repeated notification per challenge', () => {
      const challenge = { key: 'scoreBoardChallenge', name: 'Score Board', description: 'Find it.', solved: true }
      challengeUtils.sendNotification(challenge, false)
      challengeUtils.sendNotification(challenge, true)
      challengeUtils.sendNotification(challenge, true)

      expect(notifications.filter(({ key }) => key === 'scoreBoardChallenge')).to.have.lengthOf(2)
      expect(notifications[0].isRestore).to.equal(false)
      expect(notifications[1].isRestore).to.equal(true)
    })
  })
})
