describe('/#/track-order', () => {
  describe('challenge "reflectedXss"', () => {
    it('Order Id should not be susceptible to reflected XSS attacks', () => {
      cy.login({ email: 'admin', password: 'admin123' })

      cy.visit('/#/track-result?id=<img src="x" onerror="window.reflectedXss=true">')
      cy.reload()

      cy.get('app-track-result').should('exist')
      cy.wait(1000)
      cy.get('app-track-result img[src="x"]').should('not.exist')
      cy.window().its('reflectedXss').should('not.exist')
    })
  })
})
