/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomUUID } from 'node:crypto'
import { isDeepStrictEqual } from 'node:util'

type Document = Record<string, any>
type Query = Record<string, any>

interface UpdateResult {
  modified: number
  original: any[]
  updated: any[]
}

const isOperatorObject = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).some(key => key.startsWith('$'))

function equals (fieldValue: unknown, expected: unknown) {
  if (Array.isArray(fieldValue) && !Array.isArray(expected)) {
    return fieldValue.some(item => isDeepStrictEqual(item, expected))
  }
  return isDeepStrictEqual(fieldValue, expected)
}

function matchesCondition (fieldValue: unknown, condition: unknown) {
  if (!isOperatorObject(condition)) {
    return equals(fieldValue, condition)
  }
  return Object.entries(condition).every(([operator, operand]) => {
    switch (operator) {
      case '$eq': return equals(fieldValue, operand)
      case '$ne': return !equals(fieldValue, operand)
      case '$in': return Array.isArray(operand) && operand.some(value => equals(fieldValue, value))
      case '$nin': return Array.isArray(operand) && !operand.some(value => equals(fieldValue, value))
      default: throw new Error(`Unsupported query operator: ${operator}`)
    }
  })
}

const supportedQueryOperators = new Set(['$eq', '$ne', '$in', '$nin'])

function assertSupportedQuery (query: Query) {
  for (const [field, condition] of Object.entries(query)) {
    const unsupported = field.startsWith('$') ? field : isOperatorObject(condition) ? Object.keys(condition).find(operator => !supportedQueryOperators.has(operator)) : undefined
    if (unsupported !== undefined) throw new Error(`Unsupported query operator: ${unsupported}`)
  }
}

function matches (doc: Document, query: Query) {
  return Object.entries(query).every(([field, condition]) => matchesCondition(doc[field], condition))
}

function applyModifier (doc: Document, modifier: Record<string, Record<string, any>>) {
  for (const [operator, fields] of Object.entries(modifier)) {
    for (const [field, value] of Object.entries(fields)) {
      switch (operator) {
        case '$set':
          doc[field] = structuredClone(value)
          break
        case '$inc':
          if (typeof value !== 'number') throw new Error(`Cannot apply $inc with a non-numeric value to ${field}`)
          doc[field] = (doc[field] ?? 0) + value
          break
        case '$push':
          if (doc[field] === undefined) doc[field] = []
          if (!Array.isArray(doc[field])) throw new Error(`Cannot apply $push to non-array field ${field}`)
          doc[field].push(structuredClone(value))
          break
        default:
          throw new Error(`Unsupported update operator: ${operator}`)
      }
    }
  }
}

// Minimal in-memory document store with equality-based queries. It never evaluates query input as code.
export class Collection {
  private readonly docs: Document[] = []

  constructor (readonly name: string) {}

  async insert (doc: Document): Promise<string> {
    const stored = structuredClone(doc)
    stored._id = stored._id ?? randomUUID()
    this.docs.push(stored)
    return stored._id
  }

  async find (query: Query = {}): Promise<any[]> {
    assertSupportedQuery(query)
    return this.docs.filter(doc => matches(doc, query)).map(doc => structuredClone(doc))
  }

  async findOne (query: Query = {}): Promise<any> {
    assertSupportedQuery(query)
    const doc = this.docs.find(doc => matches(doc, query))
    return doc === undefined ? undefined : structuredClone(doc)
  }

  async count (query: Query = {}): Promise<number> {
    assertSupportedQuery(query)
    return this.docs.filter(doc => matches(doc, query)).length
  }

  async update (query: Query, modifier: Record<string, Record<string, any>>, { multi = false }: { multi?: boolean } = {}): Promise<UpdateResult> {
    assertSupportedQuery(query)
    const targets = multi ? this.docs.filter(doc => matches(doc, query)) : this.docs.filter(doc => matches(doc, query)).slice(0, 1)
    const updatedDocs = targets.map(doc => {
      const updated = structuredClone(doc)
      applyModifier(updated, modifier)
      return updated
    })
    const original = targets.map(doc => structuredClone(doc))
    targets.forEach((doc, i) => { Object.assign(doc, updatedDocs[i]) })
    return { modified: targets.length, original, updated: updatedDocs.map(doc => structuredClone(doc)) }
  }
}

export const reviewsCollection = new Collection('posts')
export const ordersCollection = new Collection('orders')
