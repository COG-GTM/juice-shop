/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

// @ts-expect-error FIXME due to non-existing type definitions for MarsDB
import * as MarsDB from 'marsdb'

export type SelectorValue = string | number | boolean | null
export type EqualitySelector = Record<string, SelectorValue>

const selectorMethods = new Set(['find', 'findOne', 'count', 'ids', 'update', 'remove'])

export function assertEqualitySelector (selector: unknown): asserts selector is EqualitySelector | undefined {
  if (selector === undefined) {
    return
  }
  if (selector === null || typeof selector !== 'object' || Array.isArray(selector) || Object.getPrototypeOf(selector) !== Object.prototype) {
    throw new TypeError('Selector must be a plain object')
  }
  for (const [field, value] of Object.entries(selector)) {
    if (field.startsWith('$')) {
      throw new TypeError(`Operator "${field}" is not allowed in selectors`)
    }
    if (value !== null && !['string', 'number', 'boolean'].includes(typeof value)) {
      throw new TypeError(`Selector value for "${field}" must be a string, number, boolean or null`)
    }
  }
}

function withEqualitySelectors (collection: any) {
  return new Proxy(collection, {
    get (target, property, receiver) {
      const value = Reflect.get(target, property, receiver)
      if (typeof property !== 'string' || !selectorMethods.has(property) || typeof value !== 'function') {
        return value
      }
      return (selector?: unknown, ...args: unknown[]) => {
        try {
          assertEqualitySelector(selector)
        } catch (err) {
          return Promise.reject(err)
        }
        return value.call(target, selector, ...args)
      }
    }
  })
}

export const reviewsCollection = withEqualitySelectors(new MarsDB.Collection('posts'))
export const ordersCollection = withEqualitySelectors(new MarsDB.Collection('orders'))
