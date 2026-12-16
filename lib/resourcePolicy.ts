/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response } from 'express'
import { Op, type WhereOptions } from 'sequelize'
import { AddressModel } from '../models/address'
import { BasketModel } from '../models/basket'
import * as security from './insecurity'

type Operation = 'list' | 'read' | 'create' | 'update' | 'delete'

/*
 * public: anyone, routeGuard: model has no owner, access is left to the route guards in server.ts,
 * deny: never served, admin: admins only, owner: only rows owned by the authenticated user,
 * ownerOrAdmin: owner, or any row for admins, ownerOrAnonymous (create only): owned by the authenticated user or by nobody
 */
type Rule = 'public' | 'routeGuard' | 'deny' | 'admin' | 'owner' | 'ownerOrAdmin' | 'ownerOrAnonymous'

interface Context {
  criteria: Record<string | symbol, unknown>
  attributes: Record<string, unknown>
  continue: unknown
  error: (status: number, message: string) => unknown
}

interface Ownership {
  scope: (userId: number) => Promise<WhereOptions>
  claim: (req: Request, context: Context, userId: number) => Promise<boolean>
}

interface ResourcePolicy {
  ownership?: Ownership
  rules: Record<Operation, Rule>
}

interface FinaleResource {
  list: { fetch: { before: (hook: Hook) => void } }
  read: { fetch: { before: (hook: Hook) => void } }
  update: { fetch: { before: (hook: Hook) => void } }
  delete: { fetch: { before: (hook: Hook) => void } }
  create: { write: { before: (hook: Hook) => void } }
}

type Hook = (req: Request, res: Response, context: Context) => Promise<unknown>

export async function basketIdsOf (userId: number) {
  const baskets = await BasketModel.findAll({ where: { UserId: userId }, attributes: ['id'] })
  return baskets.map(basket => basket.id)
}

const ownedByUserId: Ownership = {
  scope: async (userId) => ({ UserId: userId }),
  claim: async (req, context, userId) => {
    context.attributes.UserId = userId
    return true
  }
}

const ownedByUserIdAtOwnAddress: Ownership = {
  scope: ownedByUserId.scope,
  claim: async (req, context, userId) => {
    if (req.body.AddressId !== undefined && await AddressModel.findOne({ where: { id: req.body.AddressId, UserId: userId } }) === null) return false
    return await ownedByUserId.claim(req, context, userId)
  }
}

const ownedViaBasket: Ownership = {
  scope: async (userId) => ({ BasketId: { [Op.in]: await basketIdsOf(userId) } }),
  claim: async (req, context, userId) => (await basketIdsOf(userId)).includes(Number(req.body.BasketId))
}

const ownedAsSelf: Ownership = {
  scope: async (userId) => ({ id: userId }),
  claim: async () => false
}

const allOwner: Record<Operation, Rule> = { list: 'owner', read: 'owner', create: 'owner', update: 'owner', delete: 'owner' }

export const resourcePolicies: Record<string, ResourcePolicy> = {
  User: { ownership: ownedAsSelf, rules: { list: 'admin', read: 'ownerOrAdmin', create: 'public', update: 'deny', delete: 'deny' } },
  Product: { rules: { list: 'public', read: 'public', create: 'routeGuard', update: 'routeGuard', delete: 'deny' } },
  Feedback: { ownership: ownedByUserId, rules: { list: 'public', read: 'public', create: 'ownerOrAnonymous', update: 'deny', delete: 'ownerOrAdmin' } },
  BasketItem: { ownership: ownedViaBasket, rules: allOwner },
  Challenge: { rules: { list: 'public', read: 'deny', create: 'deny', update: 'deny', delete: 'deny' } },
  Complaint: { ownership: ownedByUserId, rules: { list: 'admin', read: 'deny', create: 'owner', update: 'deny', delete: 'deny' } },
  Recycle: { ownership: ownedByUserIdAtOwnAddress, rules: { list: 'deny', read: 'owner', create: 'owner', update: 'deny', delete: 'deny' } },
  SecurityQuestion: { rules: { list: 'public', read: 'deny', create: 'deny', update: 'deny', delete: 'deny' } },
  // answers are posted by the registration form right after the account is created, before the user has a session
  SecurityAnswer: { rules: { list: 'deny', read: 'deny', create: 'public', update: 'deny', delete: 'deny' } },
  Address: { ownership: ownedByUserId, rules: allOwner },
  PrivacyRequest: { ownership: ownedByUserId, rules: { list: 'deny', read: 'deny', create: 'owner', update: 'deny', delete: 'deny' } },
  Card: { ownership: ownedByUserId, rules: { list: 'owner', read: 'owner', create: 'owner', update: 'deny', delete: 'owner' } },
  Quantity: { rules: { list: 'public', read: 'routeGuard', create: 'deny', update: 'routeGuard', delete: 'deny' } },
  Hint: { rules: { list: 'public', read: 'deny', create: 'deny', update: 'routeGuard', delete: 'deny' } }
}

function enforce (policy: ResourcePolicy, operation: Operation, rule: Rule): Hook {
  return async (req, res, context) => {
    if (rule === 'public' || rule === 'routeGuard') return context.continue
    if (rule === 'deny') return context.error(403, 'Forbidden')

    const user = security.authenticatedUsers.from(req)
    const userId: number | undefined = user?.data?.id
    if (rule === 'ownerOrAnonymous') {
      context.attributes.UserId = userId ?? null
      return context.continue
    }
    if (userId === undefined || userId === null) return context.error(401, 'Unauthorized')

    const isAdmin = user?.data?.role === security.roles.admin
    if (rule === 'admin') return isAdmin ? context.continue : context.error(403, 'Forbidden')
    if (rule === 'ownerOrAdmin' && isAdmin) return context.continue

    const ownership = policy.ownership
    if (ownership == null) return context.error(403, 'Forbidden')
    if (operation === 'create') {
      return await ownership.claim(req, context, userId) ? context.continue : context.error(403, 'Forbidden')
    }
    context.criteria[Op.and] = [await ownership.scope(userId)]
    if (operation === 'update' && ownership === ownedByUserId) context.attributes.UserId = userId
    return context.continue
  }
}

export function applyResourcePolicy (resource: FinaleResource, name: string) {
  const policy = resourcePolicies[name]
  if (policy === undefined) throw new Error(`No access policy defined for generated resource ${name}`)
  resource.list.fetch.before(enforce(policy, 'list', policy.rules.list))
  resource.read.fetch.before(enforce(policy, 'read', policy.rules.read))
  resource.update.fetch.before(enforce(policy, 'update', policy.rules.update))
  resource.delete.fetch.before(enforce(policy, 'delete', policy.rules.delete))
  resource.create.write.before(enforce(policy, 'create', policy.rules.create))
}
