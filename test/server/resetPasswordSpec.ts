/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import sinon from 'sinon'
import chai from 'chai'
import sinonChai from 'sinon-chai'
import * as security from '../../lib/insecurity'
import { SecurityAnswerModel } from '../../models/securityAnswer'
import { UserModel } from '../../models/user'
import { resetPassword } from '../../routes/resetPassword'

const expect = chai.expect
chai.use(sinonChai)

describe('resetPassword', () => {
  afterEach(() => {
    sinon.restore()
  })

  it('should respond with 404 when the user behind a correct security answer no longer exists', async () => {
    sinon.stub(SecurityAnswerModel, 'findOne').resolves({ UserId: 4711, answer: security.hmac('answer') } as any)
    sinon.stub(UserModel, 'findByPk').resolves(null)
    const req: any = { body: { email: 'gone@juice-sh.op', answer: 'answer', new: 'pass1234', repeat: 'pass1234' }, connection: {} }
    const res: any = { status: sinon.stub().returnsThis(), send: sinon.spy(), json: sinon.spy(), __: (s: string) => s }
    const next = sinon.spy()

    await resetPassword()(req, res, next)

    expect(res.status).to.have.been.calledWith(404)
    expect(res.send).to.have.been.calledWith('User not found.')
    expect(next).to.have.callCount(0)
  })
})
