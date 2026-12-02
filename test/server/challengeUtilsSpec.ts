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
    beforeEach(() => {
      notifications.length = 0
    })

    it('keeps only one pending notification per challenge', () => {
      const challenge = { key: 'scoreBoardChallenge', name: 'Score Board', description: 'Find the score board.', solved: true }
      for (let i = 0; i < 1000; i++) {
        challengeUtils.sendNotification(challenge, true)
      }
      expect(notifications.length).to.equal(1)
      expect(notifications[0].key).to.equal('scoreBoardChallenge')
    })

    it('keeps a pending solve notification when it is repeated as a restore', () => {
      const challenge = { key: 'scoreBoardChallenge', name: 'Score Board', description: 'Find the score board.', solved: true }
      challengeUtils.sendNotification(challenge, false)
      challengeUtils.sendNotification(challenge, true)
      expect(notifications.length).to.equal(1)
      expect(notifications[0].isRestore).to.equal(false)
    })

    it('never holds more pending notifications than there are challenges', () => {
      for (let i = 0; i < 10; i++) {
        challengeUtils.sendNotification({ key: `challenge${i}`, name: `Challenge ${i}`, description: '', solved: true } as any, true)
      }
      expect(notifications.length).to.be.at.most(Object.keys(challenges).length)
    })
  })
})
