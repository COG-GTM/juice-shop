/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { TestBed } from '@angular/core/testing'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { provideHttpClientTesting } from '@angular/common/http/testing'

import { SocketIoService } from './socket-io.service'
import { UserService } from './user.service'

type AuthPayload = (cb: (data: object) => void) => void

describe('SocketIoService', () => {
  let service: SocketIoService
  let userService: UserService

  function authPayload (): object {
    let payload = {}
    ;(service.socket() as unknown as { auth: AuthPayload }).auth((data) => { payload = data })
    return payload
  }

  beforeEach(() => {
    localStorage.removeItem('token')
    TestBed.configureTestingModule({
      providers: [SocketIoService, provideHttpClient(withInterceptorsFromDi()), provideHttpClientTesting()]
    })
    service = TestBed.inject(SocketIoService)
    userService = TestBed.inject(UserService)
    vi.spyOn(service.socket(), 'disconnect').mockReturnValue(service.socket())
    vi.spyOn(service.socket(), 'connect').mockReturnValue(service.socket())
  })

  afterEach(() => {
    service.socket().close()
    localStorage.removeItem('token')
  })

  it('should be created', () => {
    expect(service).toBeTruthy()
  })

  it('sends the stored login token when connecting', () => {
    expect(authPayload()).toEqual({})

    localStorage.setItem('token', 'header.payload.signature')

    expect(authPayload()).toEqual({ token: 'header.payload.signature' })
  })

  it('reconnects with the new token after login', () => {
    localStorage.setItem('token', 'header.payload.signature')
    userService.isLoggedIn.next(true)

    expect(service.socket().disconnect).toHaveBeenCalledTimes(1)
    expect(service.socket().connect).toHaveBeenCalledTimes(1)
  })

  it('does not reconnect when the token has not changed', () => {
    localStorage.setItem('token', 'header.payload.signature')
    authPayload()
    userService.isLoggedIn.next(true)

    expect(service.socket().connect).not.toHaveBeenCalled()
  })

  it('reconnects when another tab logs in', () => {
    authPayload()
    localStorage.setItem('token', 'header.payload.signature')
    window.dispatchEvent(new StorageEvent('storage', { key: 'token' }))

    expect(service.socket().connect).toHaveBeenCalledTimes(1)
  })

  it('reconnects without a token after logout', () => {
    localStorage.setItem('token', 'header.payload.signature')
    authPayload()
    localStorage.removeItem('token')
    userService.isLoggedIn.next(false)

    expect(service.socket().connect).toHaveBeenCalledTimes(1)
  })
})
