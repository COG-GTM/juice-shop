/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { environment } from 'src/environments/environment'
import { Injectable, NgZone, inject } from '@angular/core'
import io from 'socket.io-client'
import { UserService } from './user.service'
type Socket = ReturnType<typeof io>

@Injectable({
  providedIn: 'root'
})
export class SocketIoService {
  private readonly ngZone = inject(NgZone)
  private readonly userService = inject(UserService)

  private _socket: Socket
  private connectedToken = localStorage.getItem('token')

  constructor () {
    const auth = (cb: (data: object) => void) => {
      this.connectedToken = localStorage.getItem('token')
      cb(this.connectedToken ? { token: this.connectedToken } : {})
    }
    this.ngZone.runOutsideAngular(() => {
      if (environment.hostServer === '.') {
        this._socket = io(window.location.origin, {
          path: (window.location.pathname.endsWith('/') ? window.location.pathname : window.location.pathname + '/') + 'socket.io',
          auth
        })
      } else {
        this._socket = io(environment.hostServer, { auth })
      }
    })
    const reconnectIfTokenChanged = () => {
      if (localStorage.getItem('token') !== this.connectedToken) {
        this.ngZone.runOutsideAngular(() => this._socket.disconnect().connect())
      }
    }
    this.userService.getLoggedInState().subscribe(reconnectIfTokenChanged)
    window.addEventListener('storage', (event) => {
      if (event.key === 'token') reconnectIfTokenChanged()
    })
  }

  socket () {
    return this._socket
  }
}
