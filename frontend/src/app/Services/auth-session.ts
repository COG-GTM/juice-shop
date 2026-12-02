/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { jwtDecode } from 'jwt-decode'

// The JWT itself lives only in an HttpOnly cookie set by the server. The browser keeps
// just the non-secret claims the UI needs to render logged-in state and role-based views.
const SESSION_KEY = 'session'

export interface SessionClaims {
  id?: number
  email?: string
  role?: string
  lastLoginIp?: string
}

export function startSession (token: string) {
  let data: any = {}
  try {
    data = (jwtDecode(token) as any)?.data ?? {}
  } catch (err) {
    console.log(err)
  }
  const claims: SessionClaims = { id: data.id, email: data.email, role: data.role, lastLoginIp: data.lastLoginIp }
  localStorage.removeItem('token')
  localStorage.setItem(SESSION_KEY, JSON.stringify(claims))
}

export function endSession () {
  localStorage.removeItem(SESSION_KEY)
  localStorage.removeItem('token')
}

export function isLoggedIn (): boolean {
  return localStorage.getItem(SESSION_KEY) !== null
}

export function sessionClaims (): SessionClaims | null {
  const session = localStorage.getItem(SESSION_KEY)
  if (!session) {
    return null
  }
  try {
    return JSON.parse(session)
  } catch (err) {
    console.log(err)
    return null
  }
}
