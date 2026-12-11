describe('/#/login', () => {
  beforeEach(() => {
    cy.visit('/#/login')
  })

  describe('challenge "loginAdmin"', () => {
    it('should not log in Admin with SQLI attack on email field using "\' or 1=1--"', () => {
      cy.get('#email').type("' or 1=1--")
      cy.get('#password').type('a')
      cy.get('#loginButton').click()
      cy.get('.error').should('be.visible')
    })

    it('should not log in Admin with SQLI attack on email field using "admin@<juice-sh.op>\'--"', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`admin@${appDomain}'--`)
          cy.get('#password').type('a')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.window().then((win) => { expect(win.localStorage.getItem('token')).to.equal(null) })
    })
  })

  describe('challenge "loginJim"', () => {
    it('should not log in Jim with SQLI attack on email field using "jim@<juice-sh.op>\'--"', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`jim@${appDomain}'--`)
          cy.get('#password').type('a')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.window().then((win) => { expect(win.localStorage.getItem('token')).to.equal(null) })
    })
  })

  describe('challenge "loginBender"', () => {
    it('should not log in Bender with SQLI attack on email field using "bender@<juice-sh.op>\'--"', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`bender@${appDomain}'--`)
          cy.get('#password').type('a')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.window().then((win) => { expect(win.localStorage.getItem('token')).to.equal(null) })
    })
  })

  describe('challenge "adminCredentials"', () => {
    it('should be able to log in with original (weak) admin credentials', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`admin@${appDomain}`)
          cy.get('#password').type('admin123')
          cy.get('#loginButton').click()
        }
      )
      cy.expectChallengeSolved({ challenge: 'Password Strength' })
    })
  })

  describe('challenge "loginSupport"', () => {
    it('should not be able to log in with the formerly seeded support-team password', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`support@${appDomain}`)
          cy.get('#password').type('J6aVjTgOpRs@?5l!Zkq2AYnCE@RF$P')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.request('/api/Challenges/?name=Login Support Team').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "loginRapper"', () => {
    it('should be able to log in with original MC SafeSearch credentials', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`mc.safesearch@${appDomain}`)
          cy.get('#password').type('Mr. N00dles')
          cy.get('#loginButton').click()
        }
      )
      cy.expectChallengeSolved({ challenge: 'Login MC SafeSearch' })
    })
  })

  describe('challenge "loginAmy"', () => {
    it('should be able to log in with original Amy credentials', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`amy@${appDomain}`)
          cy.get('#password').type('K1f.....................')
          cy.get('#loginButton').click()
        }
      )
      cy.expectChallengeSolved({ challenge: 'Login Amy' })
    })
  })

  describe('challenge "dlpPasswordSpraying"', () => {
    it('should not be able to log in with the formerly seeded Jannik password', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`J12934@${appDomain}`)
          cy.get('#password').type('0Y8rMnww$*9VFYE§59-!Fg1L6t&6lB')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.request('/api/Challenges/?name=Leaked Access Logs').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "twoFactorAuthUnsafeSecretStorage"', () => {
    it('should not reach the 2FA step of a protected account via SQLI on the email field', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`wurstbrot@${appDomain}'--`)
          cy.get('#password').type('Never mind...')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.get('#totpToken').should('not.exist')
      cy.request('/api/Challenges/?name=Two Factor Authentication').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "oauthUserPassword"', () => {
    it('should not be able to log in as bjoern.kimminich@gmail.com with base64-encoded email as password', () => {
      cy.get('#email').type('bjoern.kimminich@gmail.com')
      cy.get('#password').type('bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=')
      cy.get('#loginButton').click()

      cy.get('.error').should('be.visible')
      cy.request('/api/Challenges/?name=Login Bjoern').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "ghostLogin"', () => {
    it('should not be able to log in as chris.pike@juice-sh.op by using "\' or deletedAt IS NOT NULL --"', () => {
      cy.get('#email').type("' or deletedAt IS NOT NULL--")
      cy.get('#password').type('a')
      cy.get('#loginButton').click()
      cy.get('.error').should('be.visible')
    })

    it('should not be able to log in as chris.pike@juice-sh.op by using "chris.pike@juice-sh.op\' --"', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`chris.pike@${appDomain}'--`)
          cy.get('#password').type('a')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.request('/api/Challenges/?name=GDPR Data Erasure').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "ephemeralAccountant"', () => {
    it('should not log in non-existing accountant user with SQLI attack on email field using UNION SELECT payload', () => {
      cy.get('#email').type(
        "' UNION SELECT * FROM (SELECT 15 as 'id', '' as 'username', 'acc0unt4nt@juice-sh.op' as 'email', '12345' as 'password', 'accounting' as 'role', '123' as 'deluxeToken', '1.2.3.4' as 'lastLoginIp' , '/assets/public/images/uploads/default.svg' as 'profileImage', '' as 'totpSecret', 1 as 'isActive', '1999-08-16 14:14:41.644 +00:00' as 'createdAt', '1999-08-16 14:33:41.930 +00:00' as 'updatedAt', null as 'deletedAt')--"
      )
      cy.get('#password').type('a')
      cy.get('#loginButton').click()
      cy.get('.error').should('be.visible')
      cy.request('/api/Challenges/?name=Ephemeral Accountant').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "exposedCredentialsChallenge"', () => {
    it('should not be able to log in with testing credentials that are leaked on client', () => {
      cy.task<string>('GetFromConfig', 'application.domain').then(
        (appDomain: string) => {
          cy.get('#email').type(`testing@${appDomain}`)
          cy.get('#password').type('IamUsedForTesting')
          cy.get('#loginButton').click()
        }
      )
      cy.get('.error').should('be.visible')
      cy.request('/api/Challenges/?name=Exposed credentials').its('body.data.0.solved').should('equal', false)
    })
  })
})
