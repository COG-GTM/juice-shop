describe('/', () => {
  describe('challenge "jwtUnsigned"', () => {
    it('should reject an unsigned token with email jwtn3d@juice-sh.op in the payload', () => {
      const unsignedToken = 'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJkYXRhIjp7ImVtYWlsIjoiand0bjNkQGp1aWNlLXNoLm9wIn0sImlhdCI6MTUwODYzOTYxMiwiZXhwIjo5OTk5OTk5OTk5fQ.'
      cy.window().then(() => {
        localStorage.setItem('token', unsignedToken)
      })
      cy.visit('/')
      cy.request({ url: '/rest/user/whoami', headers: { Authorization: `Bearer ${unsignedToken}` } })
        .its('body.user').should('deep.equal', {})
      cy.request('/api/Challenges/?name=Unsigned JWT').its('body.data.0.solved').should('equal', false)
    })
  })

  describe('challenge "jwtForged"', () => {
    it('should reject a token HMAC-signed with public RSA key with email rsa_lord@juice-sh.op in the payload', () => {
      const forgedToken = 'eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJkYXRhIjp7ImVtYWlsIjoicnNhX2xvcmRAanVpY2Utc2gub3AifSwiaWF0IjoxNTgzMDM3NzExfQ.gShXDT5TrE5736mpIbfVDEcQbLfteJaQUG7Z0PH8Xc8'
      cy.window().then(() => {
        localStorage.setItem('token', forgedToken)
      })
      cy.visit('/#/')
      cy.request({ url: '/rest/user/whoami', headers: { Authorization: `Bearer ${forgedToken}` } })
        .its('body.user').should('deep.equal', {})
      cy.request('/api/Challenges/?name=Forged Signed JWT').its('body.data.0.solved').should('equal', false)
    })
  })
})
