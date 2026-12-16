/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import chai from 'chai'
import { ordersCollection, findOrderOfUser, findOrdersOfUser } from '../../data/mongodb'
const expect = chai.expect

describe('orderOwnership', () => {
  const maskedEmail = '*l*c*@*cm*.*x*mpl*'

  before(async () => {
    await ordersCollection.insert({ orderId: 'own1-0000000000000001', email: maskedEmail, UserId: 9001 })
    await ordersCollection.insert({ orderId: 'own2-0000000000000002', email: maskedEmail, UserId: 9002 })
  })

  it('should only return orders of the given user even when masked emails collide', async () => {
    const orders = await findOrdersOfUser(9002)
    expect(orders.map((order: any) => order.orderId)).to.deep.equal(['own2-0000000000000002'])
  })

  it('should not return an order of another user by its id', async () => {
    expect(await findOrderOfUser('own1-0000000000000001', 9002)).to.equal(undefined)
    expect(await findOrderOfUser('own1-0000000000000001', 9001)).to.include({ orderId: 'own1-0000000000000001' })
  })

  it('should return no orders without a user id', async () => {
    expect(await findOrdersOfUser(undefined)).to.deep.equal([])
    expect(await findOrderOfUser('own1-0000000000000001', undefined)).to.equal(null)
  })
})
