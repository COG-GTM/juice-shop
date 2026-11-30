describe('/', () => {
  describe('challenge "jwtUnsigned"', () => {
    it('should not accept an unsigned token with email jwtn3d@juice-sh.op in the payload ', () => {
      cy.window().then(() => {
        localStorage.setItem(
          'token',
          'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJkYXRhIjp7ImVtYWlsIjoiand0bjNkQGp1aWNlLXNoLm9wIn0sImlhdCI6MTUwODYzOTYxMiwiZXhwIjo5OTk5OTk5OTk5fQ.'
        )
      })
      cy.visit('/')
      cy.wait(2000)
      cy.window().then((win) => {
        cy.request({ url: '/api/Users', headers: { Authorization: `Bearer ${win.localStorage.getItem('token')}` }, failOnStatusCode: false }).its('status').should('equal', 401)
      })
      cy.request('/api/Challenges/?name=Unsigned JWT').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "jwtForged"', () => {
    it('should not accept a token HMAC-signed with public RSA key with email rsa_lord@juice-sh.op in the payload ', () => {
      cy.task('isWindows').then((isWindows) => {
        if (!isWindows) {
          cy.window().then(() => {
            localStorage.setItem(
              'token',
              'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImVtYWlsIjoicnNhX2xvcmRAanVpY2Utc2gub3AifSwiaWF0IjoxNTgzMDM3NzExfQ.gShXDT5TrE5736mpIbfVDEcQbLfteJaQUG7Z0PH8Xc8'
            )
          })
          cy.visit('/#/')

          cy.wait(2000)
          cy.window().then((win) => {
            cy.request({ url: '/api/Users', headers: { Authorization: `Bearer ${win.localStorage.getItem('token')}` }, failOnStatusCode: false }).its('status').should('equal', 401)
          })
          cy.request('/api/Challenges/?name=Forged Signed JWT').its('body.data.0.solved').should('equal', false)
        }
      })
    })
  })
})
