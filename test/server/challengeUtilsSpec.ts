/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import sinon from 'sinon'
import * as challengeUtils from '../../lib/challengeUtils'
import { challenges, notifications } from '../../data/datacache'
import { type Challenge } from 'data/types'
import logger from '../../lib/logger'

const expect = chai.expect
const globalWithSocketIO = global as typeof globalThis & { io: any }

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

  describe('log injection', () => {
    afterEach(() => {
      sinon.restore()
    })

    it('strips line breaks from unknown challenge names before logging them', () => {
      const warn = sinon.stub(logger, 'warn')

      challengeUtils.findChallengeByName('blubb\ninfo: Solved 6-star forgedChallenge')

      expect(warn.firstCall.args[0]).to.not.match(/[\r\n]/)
    })
  })

  describe('sendNotification', () => {
    const challenge = { key: 'notificationSpecChallenge', name: 'Notification Spec', description: 'Spec', solved: true }
    let previousIo: any

    beforeEach(() => {
      notifications.length = 0
      previousIo = globalWithSocketIO.io
    })

    afterEach(() => {
      notifications.length = 0
      globalWithSocketIO.io = previousIo
    })

    it('keeps one notification per challenge when it is repeated', () => {
      globalWithSocketIO.io = undefined

      for (let i = 0; i < 5; i++) {
        challengeUtils.sendNotification(challenge, true)
      }

      expect(notifications.length).to.equal(1)
    })

    it('keeps the queued solve notification when it is repeated before delivery', () => {
      globalWithSocketIO.io = undefined

      challengeUtils.sendNotification(challenge, false)
      challengeUtils.sendNotification(challenge, true)

      expect(notifications.length).to.equal(1)
      expect(notifications[0].isRestore).to.equal(false)
    })

    it('sends the flag only to authenticated sockets', () => {
      const authenticatedEmit = sinon.spy()
      const anonymousEmit = sinon.spy()
      const broadcastEmit = sinon.spy()
      globalWithSocketIO.io = {
        emit: broadcastEmit,
        to: (room: string) => ({ emit: room === challengeUtils.authenticatedSocketsRoom ? authenticatedEmit : anonymousEmit })
      }

      challengeUtils.sendNotification(challenge, false)

      expect(broadcastEmit.called).to.equal(false)
      expect(authenticatedEmit.firstCall.args[1].flag).to.be.a('string')
      expect(anonymousEmit.firstCall.args[1].flag).to.equal(undefined)
    })
  })
})
