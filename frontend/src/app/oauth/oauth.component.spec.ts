/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type ComponentFixture, TestBed } from '@angular/core/testing'
import { TranslateModule } from '@ngx-translate/core'
import { MatIconModule } from '@angular/material/icon'
import { MatCheckboxModule } from '@angular/material/checkbox'
import { MatFormFieldModule } from '@angular/material/form-field'
import { MatCardModule } from '@angular/material/card'
import { MatInputModule } from '@angular/material/input'

import { provideHttpClientTesting } from '@angular/common/http/testing'
import { RouterTestingModule } from '@angular/router/testing'

import { OAuthComponent } from './oauth.component'
import { LoginComponent } from '../login/login.component'
import { ReactiveFormsModule } from '@angular/forms'
import { ActivatedRoute } from '@angular/router'
import { MatTooltipModule } from '@angular/material/tooltip'
import { of, throwError } from 'rxjs'
import { UserService } from '../Services/user.service'
import { CookieModule, CookieService } from 'ngy-cookie'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'

describe('OAuthComponent', () => {
    let component: OAuthComponent
    let fixture: ComponentFixture<OAuthComponent>
    let userService: any

    beforeEach(async () => {
        userService = {
            oauthLogin: vi.fn().mockName("UserService.oauthLogin"),
            login: vi.fn().mockName("UserService.login"),
            save: vi.fn().mockName("UserService.save")
        }
        userService.oauthLogin.mockReturnValue(of({ email: '' }))
        userService.login.mockReturnValue(of({}))
        userService.save.mockReturnValue(of({}))
        userService.isLoggedIn = {
            next: vi.fn().mockName("userService.isLoggedIn.next")
        }
        userService.isLoggedIn.next.mockReturnValue({})

        TestBed.configureTestingModule({
            imports: [RouterTestingModule.withRoutes([
                    { path: 'login', component: LoginComponent }
                ]),
                ReactiveFormsModule,
                CookieModule.forRoot(),
                TranslateModule.forRoot(),
                MatInputModule,
                MatIconModule,
                MatCardModule,
                MatFormFieldModule,
                MatCheckboxModule,
                MatTooltipModule,
                OAuthComponent, LoginComponent],
            providers: [
                { provide: ActivatedRoute, useValue: { snapshot: { data: { params: '?alt=json&access_token=TEST&state=STATE' } } } },
                { provide: UserService, useValue: userService },
                provideHttpClient(withInterceptorsFromDi()),
                provideHttpClientTesting()
            ]
        })
            .compileComponents()
    })

    beforeEach(() => {
        sessionStorage.setItem('oauthState', 'STATE')
        fixture = TestBed.createComponent(OAuthComponent)
        component = fixture.componentInstance
        fixture.detectChanges()
    })

    it('should create', () => {
        expect(component).toBeTruthy()
    })

    it('removes authentication token and basket id on failed OAuth login attempt', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockReturnValue(throwError({ error: 'Error' }))
        sessionStorage.setItem('oauthState', 'STATE')
        component.ngOnInit()
        expect(localStorage.getItem('token')).toBeNull()
        expect(sessionStorage.getItem('bid')).toBeNull()
    })

    it('will create regular user account with base64 encoded reversed email as password', () => {
        userService.oauthLogin.mockReturnValue(of({ email: 'test@test.com' }))
        sessionStorage.setItem('oauthState', 'STATE')
        component.ngOnInit()
        expect(userService.save).toHaveBeenCalledWith({ email: 'test@test.com', password: 'bW9jLnRzZXRAdHNldA==', passwordRepeat: 'bW9jLnRzZXRAdHNldA==' })
    })

    it('logs in user even after failed account creation as account might already have existed from previous OAuth login', () => {
        userService.oauthLogin.mockReturnValue(of({ email: 'test@test.com' }))
        userService.save.mockReturnValue(throwError({ error: 'Account already exists' }))
        sessionStorage.setItem('oauthState', 'STATE')
        component.ngOnInit()
        expect(userService.login).toHaveBeenCalledWith({ email: 'test@test.com', password: 'bW9jLnRzZXRAdHNldA==', oauth: true })
    })

    it('removes authentication token and basket id on failed subsequent regular login attempt', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.login.mockReturnValue(throwError({ error: 'Error' }))
        component.login({ email: '' })
        expect(localStorage.getItem('token')).toBeNull()
        expect(sessionStorage.getItem('bid')).toBeNull()
    })

    it('rejects an OAuth callback whose state does not match the one sent to the provider', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockClear()
        sessionStorage.setItem('oauthState', 'OTHER')
        component.ngOnInit()
        expect(userService.oauthLogin).not.toHaveBeenCalled()
    })

    it('keeps the current session when a consumed OAuth callback is revisited', () => {
        localStorage.setItem('token', 'ACTIVE')
        sessionStorage.removeItem('oauthState')
        component.ngOnInit()
        expect(localStorage.getItem('token')).toBe('ACTIVE')
        localStorage.removeItem('token')
    })

    it('rejects an OAuth callback when no sign-in was started from this browser', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockClear()
        sessionStorage.removeItem('oauthState')
        component.ngOnInit()
        expect(userService.oauthLogin).not.toHaveBeenCalled()
    })

    it('stores the authentication token cookie with SameSite=Strict and Secure on HTTPS', () => {
        const put = vi.spyOn(TestBed.inject(CookieService), 'put')
        userService.login.mockReturnValue(of({ token: 'token' }))
        component.login({ email: '' })
        expect(put).toHaveBeenCalledWith('token', 'token', expect.objectContaining({ sameSite: 'strict', secure: window.location.protocol === 'https:' }))
    })
})
