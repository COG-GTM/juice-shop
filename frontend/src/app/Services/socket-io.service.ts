/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { environment } from 'src/environments/environment'
import { Injectable, NgZone, inject } from '@angular/core'
import io from 'socket.io-client'
type Socket = ReturnType<typeof io>

@Injectable({
  providedIn: 'root'
})
export class SocketIoService {
  private readonly ngZone = inject(NgZone)

  private _socket: Socket
  private _token: string | null = localStorage.getItem('token')

  constructor () {
    const auth = (cb: (data: object) => void) => {
      this._token = localStorage.getItem('token')
      cb({ token: this._token ?? undefined })
    }
    this.ngZone.runOutsideAngular(() => {
      if (environment.hostServer === '.') {
        this._socket = io(window.location.origin, {
          auth,
          path: (window.location.pathname.endsWith('/') ? window.location.pathname : window.location.pathname + '/') + 'socket.io'
        })
      } else {
        this._socket = io(environment.hostServer, { auth })
      }
    })
  }

  socket () {
    if (this._socket.connected && localStorage.getItem('token') !== this._token) {
      this._socket.disconnect().connect()
    }
    return this._socket
  }
}
