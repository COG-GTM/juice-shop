/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { HTTP_INTERCEPTORS, HttpClient, provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing'
import { TestBed } from '@angular/core/testing'
import { RequestInterceptor } from './request.interceptor'

describe('RequestInterceptor', () => {
    let http: HttpClient
    let httpMock: HttpTestingController

    beforeEach(() => {
        TestBed.configureTestingModule({
            providers: [
                { provide: HTTP_INTERCEPTORS, useClass: RequestInterceptor, multi: true },
                provideHttpClient(withInterceptorsFromDi()),
                provideHttpClientTesting()
            ]
        })
        http = TestBed.inject(HttpClient)
        httpMock = TestBed.inject(HttpTestingController)
        localStorage.setItem('token', 'TOKEN')
        localStorage.setItem('email', 'user@juice-sh.op')
    })

    afterEach(() => {
        httpMock.verify()
        localStorage.removeItem('token')
        localStorage.removeItem('email')
    })

    it('adds the authentication token and email to requests for the backend', () => {
        http.get('/rest/user/whoami').subscribe()
        const req = httpMock.expectOne('/rest/user/whoami')
        expect(req.request.headers.get('Authorization')).toBe('Bearer TOKEN')
        expect(req.request.headers.get('X-User-Email')).toBe('user@juice-sh.op')
        req.flush({})
    })

    it('does not send the authentication token or email to other hosts', () => {
        http.get('https://example.com/collect').subscribe()
        const req = httpMock.expectOne('https://example.com/collect')
        expect(req.request.headers.has('Authorization')).toBe(false)
        expect(req.request.headers.has('X-User-Email')).toBe(false)
        req.flush({})
    })
})
