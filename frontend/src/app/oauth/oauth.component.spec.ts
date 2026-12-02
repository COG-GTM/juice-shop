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
import { ConfigurationService } from '../Services/configuration.service'
import { CookieModule } from 'ngy-cookie'
import { provideHttpClient, withInterceptorsFromDi } from '@angular/common/http'

describe('OAuthComponent', () => {
    let component: OAuthComponent
    let fixture: ComponentFixture<OAuthComponent>
    let userService: any
    let configurationService: any

    beforeEach(async () => {
        sessionStorage.setItem('oauthState', 'STATE')
        configurationService = {
            getApplicationConfiguration: vi.fn().mockName("ConfigurationService.getApplicationConfiguration")
        }
        configurationService.getApplicationConfiguration.mockReturnValue(of({ application: { googleOauth: { clientId: 'CLIENT_ID' } } }))
        userService = {
            oauthLogin: vi.fn().mockName("UserService.oauthLogin"),
            oauthTokenInfo: vi.fn().mockName("UserService.oauthTokenInfo"),
            login: vi.fn().mockName("UserService.login"),
            save: vi.fn().mockName("UserService.save")
        }
        userService.oauthLogin.mockReturnValue(of({ email: '' }))
        userService.oauthTokenInfo.mockReturnValue(of({ aud: 'CLIENT_ID' }))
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
                { provide: ActivatedRoute, useValue: { snapshot: { data: { params: '#access_token=TEST&token_type=Bearer&state=STATE' } } } },
                { provide: UserService, useValue: userService },
                { provide: ConfigurationService, useValue: configurationService },
                provideHttpClient(withInterceptorsFromDi()),
                provideHttpClientTesting()
            ]
        })
            .compileComponents()
    })

    beforeEach(() => {
        fixture = TestBed.createComponent(OAuthComponent)
        component = fixture.componentInstance
        fixture.detectChanges()
    })

    it('should create', () => {
        expect(component).toBeTruthy()
    })

    it('rejects OAuth callback without a previously stored state', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockClear()
        userService.oauthTokenInfo.mockClear()
        sessionStorage.removeItem('oauthState')
        component.ngOnInit()
        expect(userService.oauthTokenInfo).not.toHaveBeenCalled()
        expect(userService.oauthLogin).not.toHaveBeenCalled()
    })

    it('rejects OAuth callback with mismatching state', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockClear()
        userService.oauthTokenInfo.mockClear()
        sessionStorage.setItem('oauthState', 'OTHER_STATE')
        component.ngOnInit()
        expect(userService.oauthTokenInfo).not.toHaveBeenCalled()
        expect(userService.oauthLogin).not.toHaveBeenCalled()
    })

    it('consumes the stored state so it cannot be replayed', () => {
        expect(sessionStorage.getItem('oauthState')).toBeNull()
    })

    it('rejects access token issued for a different client id', () => {
        vi.spyOn(console, 'log').mockImplementation(() => {})
        userService.oauthLogin.mockClear()
        userService.oauthTokenInfo.mockReturnValue(of({ aud: 'ATTACKER_CLIENT_ID' }))
        sessionStorage.setItem('oauthState', 'STATE')
        component.ngOnInit()
        expect(userService.oauthLogin).not.toHaveBeenCalled()
        expect(localStorage.getItem('token')).toBeNull()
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
})
